import asyncio
import base64
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from threading import Lock
from tkinter import TclError, Tk, simpledialog
from typing import Literal

from operation_log import LOG_DIR, record_operation
from powershell_runner import POWERSHELL_QUERY_ERRORS, run_powershell_json

VMX_MEMORY_FILE = LOG_DIR / "vmx_paths.json"
_LEGACY_VMX_MEMORY_FILE = Path(__file__).with_name("vmx_paths.json")
VMX_PICKER_LOCK = Lock()
VMWARE_DEFAULT_NETWORKS = {"bridged": "VMnet0", "hostonly": "VMnet1", "nat": "VMnet8"}
WINDOWS_GUEST_IPV4_CONFIGURATION = """
$tunnelInterfaceType = 131
$ipv4Adapters = @(Get-NetIPConfiguration -All | Where-Object {
    $_.NetAdapter -and ($_.NetAdapter.InterfaceType -ne $tunnelInterfaceType -or $_.IPv4Address)
})
function Get-IPv4DnsServers($adapter) {
    foreach ($server in $adapter.DNSServer.ServerAddresses) {
        $address = $null
        if ([Net.IPAddress]::TryParse($server, [ref]$address) -and
            $address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
            $server
        }
    }
}
"""

WINDOWS_GUEST_NETWORK_QUERY = WINDOWS_GUEST_IPV4_CONFIGURATION + """
$interfaces = @($ipv4Adapters | ForEach-Object {
    $dhcpStatus = switch -Regex ([string]$_.NetIPv4Interface.Dhcp) {
        '^(Enabled|1)$' { 'enabled' }
        '^(Disabled|0)$' { 'disabled' }
        default { 'unknown' }
    }
    @{
        InterfaceAlias = $_.InterfaceAlias
        InterfaceIndex = $_.InterfaceIndex
        mac = [string]$_.NetAdapter.MacAddress
        dhcp_status = $dhcpStatus
        ipv4 = @($_.IPv4Address | Select-Object IPAddress, PrefixLength)
        gateways = @($_.IPv4DefaultGateway.NextHop | Where-Object { $_ })
        dns_servers = @(Get-IPv4DnsServers $_)
    }
})

ConvertTo-Json -InputObject $interfaces -Depth 5 -Compress
"""

WINDOWS_GUEST_ROUTES_QUERY = """
$routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
    Select-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric)
$missing = @($routes | Where-Object { $null -eq $_.InterfaceMetric })
if ($missing.Count -gt 0) {
    $metrics = @{}
    try {
        Get-NetIPInterface -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {
            $metrics[[uint32]$_.InterfaceIndex] = $_.InterfaceMetric
        }
    } catch {
        # The route table remains useful when interface metrics are unavailable.
    }
    foreach ($route in $missing) {
        $route.InterfaceMetric = $metrics[[uint32]$route.InterfaceIndex]
    }
}
ConvertTo-Json -InputObject $routes -Depth 5 -Compress
"""

WINDOWS_GUEST_PROBE_ROUTE = """
function Find-ProbeInterface($address) {
    Find-NetRoute -RemoteIPAddress $address | Where-Object DestinationPrefix |
        Select-Object -First 1 -ExpandProperty InterfaceIndex
}
"""

WINDOWS_GUEST_GATEWAY_PROBE = WINDOWS_GUEST_PROBE_ROUTE + """
$gateways = Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
    Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -and $_.NextHop -ne '0.0.0.0' } |
    Select-Object InterfaceIndex, NextHop -Unique
$tests = @(foreach ($g in $gateways) {
    $row = @{ Gateway=$g.NextHop; InterfaceIndex=$g.InterfaceIndex; Status='route_unavailable'; RoundTripTimeMs=$null; IcmpStatus=$null }
    try {
        $index = Find-ProbeInterface $g.NextHop
        if ($null -ne $index -and $index -ne $g.InterfaceIndex) { $row.Status = 'route_uses_other_adapter' }
        if ($null -ne $index -and $index -eq $g.InterfaceIndex) {
            $target = [Net.IPAddress]$g.NextHop
            $ping = [Net.NetworkInformation.Ping]::new()
            try { $reply = $ping.Send($target, 1000) } finally { $ping.Dispose() }
            $row.IcmpStatus = $reply.Status.ToString()
            $row.Status = 'no_reply'
            if ($reply.Status -eq 'Success' -and $target.Equals($reply.Address)) {
                $row.Status = 'reply'
                $row.RoundTripTimeMs = $reply.RoundtripTime
            }
        }
    } catch { $row.Status = 'probe_failed' }
    $row
})
ConvertTo-Json -InputObject $tests -Compress
"""

WINDOWS_GUEST_EXTERNAL_PROBE = WINDOWS_GUEST_PROBE_ROUTE + """
$tests = @(foreach ($address in @('1.1.1.1', '8.8.8.8')) {
    $row = @{ Target=$address; Port=443; InterfaceIndex=$null; Status='route_unavailable' }
    try {
        $row.InterfaceIndex = Find-ProbeInterface $address
        if ($null -ne $row.InterfaceIndex) {
            $client = [Net.Sockets.TcpClient]::new()
            try {
                $task = $client.ConnectAsync([Net.IPAddress]$address, 443)
                $row.Status = if ($task.Wait(2000)) { 'connected' } else { 'timed_out' }
            } catch { $row.Status = 'connect_failed' }
            finally { $client.Dispose() }
        }
    } catch { $row.Status = 'probe_failed' }
    $row
})
ConvertTo-Json -InputObject $tests -Compress
"""

WINDOWS_GUEST_DNS_PROBE = WINDOWS_GUEST_IPV4_CONFIGURATION + WINDOWS_GUEST_PROBE_ROUTE + """
$queryName = 'example.com.'
$tests = @(foreach ($adapter in $ipv4Adapters) {
    foreach ($resolver in (Get-IPv4DnsServers $adapter | Select-Object -Unique)) {
        $row = @{
            InterfaceIndex = $adapter.InterfaceIndex
            ProbeInterfaceIndex = $null
            Server = $resolver
            QueryName = $queryName
            Status = 'probe_failed'
            IPv4Addresses = @()
            ErrorId = $null
        }
        try {
            $row.ProbeInterfaceIndex = Find-ProbeInterface $resolver
            if ($null -eq $row.ProbeInterfaceIndex) {
                $row.Status = 'route_unavailable'
            } elseif ($row.ProbeInterfaceIndex -ne $adapter.InterfaceIndex) {
                $row.Status = 'route_uses_other_adapter'
            } else {
                $row.Status = 'query_failed'
                $row.IPv4Addresses = @(
                    Resolve-DnsName -Name $queryName -Type A -Server $resolver -DnsOnly -NoHostsFile -QuickTimeout |
                    Where-Object { $_.Type -eq 'A' -and $_.Section -eq 'Answer' -and $_.IPAddress } |
                    Select-Object -ExpandProperty IPAddress -Unique
                )
                $row.Status = if ($row.IPv4Addresses.Count -gt 0) { 'resolved' } else { 'no_a_record' }
            }
        } catch {
            $row.ErrorId = ($_.FullyQualifiedErrorId -split ',', 2)[0]
        }
        $row
    }
})
ConvertTo-Json -InputObject $tests -Depth 4 -Compress
"""


class GuestQueryError(RuntimeError):
    """A guest collection failure with a fixed, public-safe stage code."""


def read_vmx_adapters(vmx_path: Path, *, include_mac: bool = False) -> list[dict]:
    text = vmx_path.read_text(encoding="utf-8-sig", errors="replace")
    pattern = (
        r'(?im)^[ \t]*ethernet(\d+)\.(present|connectiontype|vnet|displayname|startconnected|addresstype|generatedaddress|address)'
        r'[ \t]*=[ \t]*"([^"\r\n]*)"'
    )

    adapters = {}
    for index, field, value in re.findall(pattern, text):
        adapters.setdefault(int(index), {})[field.lower()] = value.strip()

    result = []
    for index, fields in sorted(adapters.items()):
        if fields.get("present", "").lower() != "true":
            continue

        mode = fields.get("connectiontype", "").lower() or None
        network_label = fields.get("vnet") if mode == "custom" else fields.get("displayname")
        vmnet = re.fullmatch(r"vmnet([0-9]+)", network_label or "", re.IGNORECASE)
        configured_vmnet = network_label if mode == "custom" else None
        if vmnet:
            configured_vmnet = f"VMnet{vmnet[1]}"
        start_connected = fields.get("startconnected", "").lower()
        adapter = {
            "adapter_id": f"ethernet{index}",
            "mode": mode,
            "configured_vmnet": configured_vmnet,
            "connect_at_power_on": {"true": True, "false": False}.get(start_connected),
        }
        if include_mac:
            address_type = fields.get("addresstype", "").lower()
            mac_key = "address" if address_type == "static" else "generatedaddress"
            adapter["mac"] = fields.get(mac_key) or None
        result.append(adapter)

    return result


def normalize_mac(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    mac = re.sub(r"[:-]", "", value.strip()).lower()
    if mac == "000000000000" or not re.fullmatch(r"[0-9a-f]{12}", mac):
        return None
    return mac


def match_guest_adapters(adapters: list[dict], guest_network: list[dict] | None) -> None:
    vmx_by_mac = {}
    for adapter in adapters:
        mac = normalize_mac(adapter.pop("mac", None))
        if mac:
            vmx_by_mac.setdefault(mac, []).append(adapter)

    guest_rows = guest_network or []
    guest_macs = [normalize_mac(row.pop("mac", None)) for row in guest_rows]
    guest_mac_counts = Counter(guest_macs)
    for row, mac in zip(guest_rows, guest_macs, strict=True):
        candidates = vmx_by_mac.get(mac, [])
        match = candidates[0] if len(candidates) == 1 and guest_mac_counts[mac] == 1 else {}
        row["vmx_adapter_id"] = match.get("adapter_id")
        row["vmnet"] = match.get("vmnet")
        row["vmnet_source"] = match.get("vmnet_source")


def read_vmware_host_networks() -> dict:
    command = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$bridgePath = 'HKLM:\SYSTEM\CurrentControlSet\Services\VMnetBridge\Parameters\Adapters'
$bridged = @(Get-ChildItem -LiteralPath $bridgePath -ErrorAction SilentlyContinue |
    ForEach-Object {
        $number = $_.GetValue('VMnet')
        if ($number -is [int] -and $number -ge 0) { "VMnet$number" }
    })
$adapters = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
    ForEach-Object {
        if ($_.Description -match '^VMware Virtual Ethernet Adapter for VMnet(\d+)(?: #\d+)?$') {
            $vmnet = "VMnet$($Matches[1])"
            $addresses = @($_.GetIPProperties().UnicastAddresses | ForEach-Object {
                if ($_.Address.AddressFamily -eq 'InterNetwork') {
                    "$($_.Address)/$($_.PrefixLength)"
                }
            })
            @{ vmnet = $vmnet; addresses = $addresses }
        }
    })
@{ bridged = $bridged; adapters = $adapters } | ConvertTo-Json -Depth 5 -Compress
"""
    sources_unavailable = []
    try:
        host = run_powershell_json(command)
    except POWERSHELL_QUERY_ERRORS:
        host = {"bridged": [], "adapters": []}
        sources_unavailable.append("windows_vmware_networks")

    networks = {name: {"mode": "bridged", "mode_source": "bridge_binding"}
                for name in host["bridged"]}
    host_subnets = {}
    for adapter in host["adapters"]:
        name = adapter["vmnet"]
        networks.setdefault(name, {})
        for address in adapter["addresses"]:
            ip = ipaddress.IPv4Interface(address)
            if not ip.ip.is_link_local:
                host_subnets.setdefault(name, set()).add(str(ip.network))

    config_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "VMware"
    try:
        nat_config = (config_dir / "vmnetnat.conf").read_text(encoding="utf-8-sig", errors="replace")
        section = re.search(r"(?ims)^[ \t]*\[host\][ \t]*\r?\n(.*?)(?=^[ \t]*\[|\Z)", nat_config)
        if section:
            device = re.search(r"(?im)^[ \t]*device[ \t]*=[ \t]*vmnet([0-9]+)\b", section[1])
            gateway = re.search(r"(?im)^[ \t]*ip[ \t]*=[ \t]*([0-9.]+(?:/[0-9]+)?)", section[1])
            if device:
                network = networks.setdefault(f"VMnet{device[1]}", {})
                network.update(mode="nat", mode_source="nat_config")
                if gateway:
                    ip = ipaddress.IPv4Interface(gateway[1])
                    network["nat_gateway"] = str(ip.ip)
                    if "/" in gateway[1]:
                        network["subnet"] = str(ip.network)
                        network["subnet_source"] = "nat_config"
    except (OSError, ValueError):
        sources_unavailable.append("vmware_nat_config")

    dhcp_subnets = None
    try:
        dhcp_config = (config_dir / "vmnetdhcp.conf").read_text(encoding="utf-8-sig", errors="replace")
        dhcp_subnets = {
            str(ipaddress.IPv4Network((address, mask)))
            for address, mask in re.findall(
                r"(?im)^[ \t]*subnet[ \t]+([0-9.]+)[ \t]+netmask[ \t]+([0-9.]+)\s*\{",
                dhcp_config,
            )
        }
    except (OSError, ValueError):
        sources_unavailable.append("vmware_dhcp_config")

    for name, network in networks.items():
        if name == "VMnet1" and "mode" not in network:
            network.update(mode="hostonly", mode_source="vmware_default")
        candidates = host_subnets.get(name, set())
        if "subnet" not in network and len(candidates) == 1:
            network["subnet"] = next(iter(candidates))
            network["subnet_source"] = "host_adapter"
        subnet = network.get("subnet")
        network["dhcp_configured"] = (
            subnet in dhcp_subnets if subnet and dhcp_subnets is not None else None
        )

    return {
        "networks": [
            {
                "vmnet": name,
                "mode": None,
                "mode_source": None,
                "subnet": None,
                "subnet_source": None,
                **network,
            }
            for name, network in sorted(networks.items(), key=lambda row: int(row[0][5:]))
        ],
        "sources_unavailable": sources_unavailable,
    }


def _is_usable_vmx_path(path: Path) -> bool:
    return path.is_absolute() and path.suffix.lower() == ".vmx" and path.is_file()


def select_vmx_path(vm_name: str) -> tuple[Path | None, str]:
    command = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.Windows.Forms

$owner = [System.Windows.Forms.Form]::new()
$dialog = [System.Windows.Forms.OpenFileDialog]::new()
try {
    $owner.TopMost = $true
    $dialog.Title = 'Troublest - Select the VMX file for ' + $env:TROUBLEST_VM_NAME
    $dialog.Filter = 'VMware configuration (*.vmx)|*.vmx'
    $dialog.CheckFileExists = $true
    $dialog.Multiselect = $false
    $dialog.RestoreDirectory = $true
    if ($dialog.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {
        [Console]::Write($dialog.FileName)
    }
}
finally {
    $dialog.Dispose()
    $owner.Dispose()
}
"""
    try:
        result = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive",
                "-STA", "-Command", command,
            ],
            capture_output=True,
            encoding="utf-8",
            env={**os.environ, "TROUBLEST_VM_NAME": vm_name},
            creationflags=subprocess.CREATE_NO_WINDOW,
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        return None, "vmx_picker_timeout"
    except (OSError, UnicodeError):
        return None, "vmx_picker_unavailable"

    if result.returncode != 0:
        return None, "vmx_picker_unavailable"
    if not result.stdout:
        return None, "vmx_selection_cancelled"

    path = Path(result.stdout)
    if not _is_usable_vmx_path(path):
        return None, "vmx_unavailable"
    return path, "selected"


def save_vmx_paths(paths: dict[str, str]) -> None:
    VMX_MEMORY_FILE.parent.mkdir(exist_ok=True)
    temporary_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=VMX_MEMORY_FILE.parent, delete=False
        ) as file:
            temporary_path = Path(file.name)
            json.dump(paths, file, ensure_ascii=False, indent=2)
            file.write("\n")
        temporary_path.replace(VMX_MEMORY_FILE)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def get_vmware_vmx(vm_name: str) -> tuple[Path | None, str]:
    with VMX_PICKER_LOCK:
        try:
            try:
                saved = VMX_MEMORY_FILE.read_text(encoding="utf-8-sig")
            except FileNotFoundError:
                saved = _LEGACY_VMX_MEMORY_FILE.read_text(encoding="utf-8-sig")
            paths = json.loads(saved)
        except FileNotFoundError:
            paths = {}
        except (OSError, ValueError):
            return None, "vmx_memory_unavailable"
        if not isinstance(paths, dict):
            return None, "vmx_memory_unavailable"

        name_key = vm_name.casefold()
        saved_name = next((name for name in paths if name.casefold() == name_key), vm_name)
        saved_path = paths.get(saved_name)
        if isinstance(saved_path, str):
            path = Path(saved_path)
            if _is_usable_vmx_path(path):
                return path, "remembered"

        path, status = select_vmx_path(vm_name)
        if path is None:
            return None, status

        paths[saved_name] = str(path)
        try:
            save_vmx_paths(paths)
        except OSError:
            return None, "vmx_memory_unavailable"
        return path, status


def find_vmrun() -> Path | None:
    for variable in ("ProgramFiles(x86)", "ProgramFiles"):
        folder = os.environ.get(variable)
        if not folder:
            continue

        executable = Path(folder) / "VMware" / "VMware Workstation" / "vmrun.exe"
        if executable.is_file():
            return executable

    executable = shutil.which("vmrun.exe")
    return Path(executable).resolve() if executable else None


def run_vmrun(vmrun: Path, *arguments: str) -> tuple[int, str]:
    try:
        result = subprocess.run(
            [str(vmrun), "-T", "ws", *arguments],
            capture_output=True,
            encoding="mbcs",
            errors="replace",
            timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""

    return result.returncode, result.stdout.strip()


def encode_windows_guest_network_query(
    guest_file: str, query: str = WINDOWS_GUEST_NETWORK_QUERY, *, guest_script: str | None = None
) -> str:
    path_token = base64.b64encode(guest_file.encode("utf-8")).decode("ascii")
    if guest_script is not None:
        script_token = base64.b64encode(guest_script.encode("utf-8")).decode("ascii")
        query = (
            "$queryPath = [Text.Encoding]::UTF8.GetString("
            f"[Convert]::FromBase64String('{script_token}'))\n"
            "& ([scriptblock]::Create([IO.File]::ReadAllText($queryPath, [Text.Encoding]::UTF8)))"
        )
    script = (
        "$ErrorActionPreference = 'Stop'\n"
        "$outputPath = [Text.Encoding]::UTF8.GetString("
        f"[Convert]::FromBase64String('{path_token}'))\n"
        "$networkJson = & {\n"
        f"{query}\n"
        "}\n"
        "Set-Content -LiteralPath $outputPath -Value $networkJson -Encoding UTF8 -ErrorAction Stop\n"
    )
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def prompt_guest_credentials(vm_name: str) -> tuple[str, str] | None:
    root = Tk()
    root.withdraw()
    root.attributes("-topmost", True)

    try:
        username = simpledialog.askstring(
            "Troublest", f"请输入 {vm_name} 的客户机用户名", parent=root
        )
        if not username or not username.strip():
            return None

        password = simpledialog.askstring(
            "Troublest", "请输入客户机密码", show="*", parent=root
        )
        if password is None:
            return None

        return username.strip(), password
    finally:
        root.destroy()


def _read_windows_guest_query(
    vmrun: Path, vmx: str, auth: tuple[str, ...], query: str, *, stage_query: bool = False
) -> list[dict]:
    code, guest_file = run_vmrun(vmrun, *auth, "createTempfileInGuest", vmx)
    if code != 0 or not guest_file:
        raise GuestQueryError("guest_tempfile_failed")

    guest_script = f"{guest_file}.ps1" if stage_query else None
    try:
        with TemporaryDirectory(prefix="troublest-") as folder:
            if guest_script is not None:
                local_script = Path(folder) / "query.ps1"
                local_script.write_text(query, encoding="utf-8")
                code, _ = run_vmrun(
                    vmrun, *auth, "CopyFileFromHostToGuest", vmx, str(local_script), guest_script
                )
                if code != 0:
                    raise GuestQueryError("guest_script_copy_failed")

            encoded = encode_windows_guest_network_query(guest_file, query, guest_script=guest_script)
            code, _ = run_vmrun(
                vmrun, *auth, "runProgramInGuest", vmx,
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded,
            )
            if code != 0:
                raise GuestQueryError("guest_program_failed")

            local_file = Path(folder) / "guest_network.json"
            code, _ = run_vmrun(
                vmrun, *auth, "CopyFileFromGuestToHost", vmx, guest_file, str(local_file)
            )
            if code != 0:
                raise GuestQueryError("guest_result_copy_failed")
            data = json.loads(local_file.read_text(encoding="utf-8-sig"))
            if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
                raise GuestQueryError("guest_result_invalid")
            return data
    except ValueError:
        raise GuestQueryError("guest_result_invalid") from None
    except OSError:
        raise GuestQueryError("host_result_read_failed") from None
    finally:
        if guest_script is not None:
            run_vmrun(vmrun, *auth, "deleteFileInGuest", vmx, guest_script)
        run_vmrun(vmrun, *auth, "deleteFileInGuest", vmx, guest_file)


def _read_windows_guest_probe(
    vmrun: Path, vmx: str, auth: tuple[str, ...], query: str, *, empty_status: str = "collected"
) -> dict:
    try:
        rows = _read_windows_guest_query(vmrun, vmx, auth, query, stage_query=True)
        return {"status": "collected" if rows else empty_status, "tests": rows}
    except GuestQueryError as exc:
        return {"status": "read_failed", "tests": None, "error": str(exc)}


def read_windows_guest_network(
    vmrun: Path, vmx_path: Path, username: str, password: str, *,
    include_routes: bool = False, include_connectivity: bool = False,
    include_dns_resolution: bool = False,
) -> list[dict] | dict:
    auth = ("-gu", username, "-gp", password)
    vmx = str(vmx_path)
    interfaces = _read_windows_guest_query(vmrun, vmx, auth, WINDOWS_GUEST_NETWORK_QUERY, stage_query=True)
    if not (include_routes or include_connectivity or include_dns_resolution):
        return interfaces

    result = {"guest_network": interfaces}
    if include_routes:
        try:
            result["guest_routes"] = _read_windows_guest_query(vmrun, vmx, auth, WINDOWS_GUEST_ROUTES_QUERY)
            result["guest_routes_status"] = "collected"
        except GuestQueryError as exc:
            result["guest_routes"] = None
            result["guest_routes_status"] = "read_failed"
            result["guest_routes_error"] = str(exc)

    if include_connectivity:
        connectivity = {
            "gateway": _read_windows_guest_probe(
                vmrun, vmx, auth, WINDOWS_GUEST_GATEWAY_PROBE, empty_status="no_default_gateway"
            ),
            "external": _read_windows_guest_probe(vmrun, vmx, auth, WINDOWS_GUEST_EXTERNAL_PROBE),
        }
        failures = sum(section["status"] == "read_failed" for section in connectivity.values())
        result["guest_connectivity"] = connectivity
        result["guest_connectivity_status"] = ("collected", "partial", "read_failed")[failures]
    if include_dns_resolution:
        result["guest_dns_resolution"] = _read_windows_guest_probe(
            vmrun, vmx, auth, WINDOWS_GUEST_DNS_PROBE, empty_status="no_ipv4_dns_servers"
        )
    return result


async def diagnose_vm_network(
    vm_name: str,
    guest_ipv4: str | None = None,
    include_guest_network: bool = False,
    guest_os: Literal["windows", "linux"] | None = None,
    include_guest_routes: bool = False,
    include_guest_connectivity: bool = False,
    include_guest_dns_resolution: bool = False,
) -> dict:
    """Read VMware VM adapter settings and the host's VMnet configuration.

    For VMware DHCP setup, match adapters[].vmnet to host_networks[].vmnet
    and inspect dhcp_configured. This indicates a matching host DHCP scope.
    For the Windows guest's IPv4 DHCP client setting, set include_guest_network
    to true and guest_os to windows. Read guest_network[].dhcp_status for
    each adapter. An enabled client setting does not confirm a DHCP lease.
    For the Windows guest's active IPv4 routing table, set include_guest_routes
    to true. This also collects guest_network. Match guest_routes[].InterfaceIndex
    to guest_network[].InterfaceIndex and check guest_routes_status. The guest
    IPv4 interface table supplies missing InterfaceMetric values when available.
    On a read failure, use guest_network_error or guest_routes_error to identify
    the stage.
    Set include_guest_connectivity to true for ICMP to the Windows guest's
    IPv4 default gateways and TCP 443 to fixed public IPv4 endpoints. These
    run inside the guest. Read guest_connectivity.gateway and .external;
    check the per-target Status and match InterfaceIndex to guest_network.
    A gateway with no ICMP reply can still forward traffic.
    Set include_guest_dns_resolution to true to query example.com. A records
    from the guest's configured IPv4 DNS servers. Check per-server Status in
    guest_dns_resolution.tests. Guest adapter details and DNS probes omit
    tunnels without an IPv4 address and only report IPv4 DNS server addresses.
    """
    result = {}
    try:
        result = await _diagnose_vm_network(
            vm_name, guest_ipv4, include_guest_network, guest_os,
            include_guest_routes, include_guest_connectivity, include_guest_dns_resolution,
        )
        return result
    finally:
        status = (
            result.get("guest_routes_error")
            or result.get("guest_network_error")
            or (result.get("guest_dns_resolution") or {}).get("error")
            or result.get("guest_dns_resolution_status")
            or result.get("guest_connectivity_status")
            or result.get("guest_routes_status")
            or result.get("guest_network_status")
            or result.get("guest_tools_state")
            or result.get("status")
            or result.get("error")
            or "failed"
        )
        try:
            record_operation("diagnose_vm_network", result.get("success", False), status=status)
        except OSError:
            logging.getLogger(__name__).warning("Could not write the VM diagnostic operation log.")


async def _diagnose_vm_network(
    vm_name: str,
    guest_ipv4: str | None,
    include_guest_network: bool,
    guest_os: Literal["windows", "linux"] | None,
    include_guest_routes: bool = False,
    include_guest_connectivity: bool = False,
    include_guest_dns_resolution: bool = False,
) -> dict:
    vm_name = vm_name.strip()
    if not vm_name or "\x00" in vm_name:
        return {"success": False, "error": "invalid_vm_name"}

    if guest_ipv4 is not None:
        try:
            guest_ipv4 = str(ipaddress.IPv4Address(guest_ipv4.strip()))
        except ipaddress.AddressValueError:
            return {"success": False, "error": "invalid_guest_ipv4"}

    if include_guest_routes or include_guest_connectivity or include_guest_dns_resolution:
        include_guest_network = True
        guest_os = guest_os or "windows"

    vmx_path, status = await asyncio.to_thread(get_vmware_vmx, vm_name)
    if vmx_path is None:
        return {"success": False, "error": status}
    try:
        adapters = await asyncio.to_thread(
        read_vmx_adapters, vmx_path,
        include_mac=include_guest_network and guest_os == "windows",
        )
    except OSError:
        return {"success": False, "error": "vmx_read_failed"}

    host_configuration = await asyncio.to_thread(read_vmware_host_networks)
    host_networks = {network["vmnet"]: network for network in host_configuration["networks"]}
    for adapter in adapters:
        name = adapter["configured_vmnet"]
        mode = adapter["mode"]
        vmnet_source = "vmx" if name else None
        default_name = VMWARE_DEFAULT_NETWORKS.get(mode)
        if name is None and default_name in host_networks:
            if host_networks[default_name]["mode"] in (mode, None):
                name = default_name
                vmnet_source = "vmware_default"
        host_network = host_networks.get(name)
        adapter["vmnet"] = name
        adapter["vmnet_source"] = vmnet_source
        if host_network and mode is None:
            adapter["mode"] = host_network["mode"]
    guest_tools_state = None
    if include_guest_network:
        vmrun = find_vmrun()
        if vmrun is None:
            guest_tools_state = "vmrun_not_found"
        else:
            code, output = await asyncio.to_thread(
                run_vmrun, vmrun, "checkToolsState", str(vmx_path)
            )
            state = output.lower()
            guest_tools_state = (
                state if code == 0 and state in {"running", "installed", "unknown"}
                else "unavailable"
            )

    guest_network = None
    guest_network_status = None
    guest_network_error = None
    guest_routes = None
    guest_routes_status = None
    guest_routes_error = None
    guest_connectivity = None
    guest_connectivity_status = None
    guest_dns_resolution = None
    if include_guest_network and guest_os is not None:
        if guest_os != "windows":
            guest_network_status = "unsupported_guest_os"
        elif guest_tools_state != "running" or vmrun is None:
            guest_network_status = "tools_unavailable"
        else:
            try:
                credentials = await asyncio.to_thread(prompt_guest_credentials, vm_name)
                if credentials is None:
                    guest_network_status = "cancelled"
                else:
                    guest_result = await asyncio.to_thread(
                        read_windows_guest_network, vmrun, vmx_path, *credentials,
                        include_routes=include_guest_routes,
                        include_connectivity=include_guest_connectivity,
                        include_dns_resolution=include_guest_dns_resolution,
                    )
                    if isinstance(guest_result, dict):
                        guest_network = guest_result["guest_network"]
                        guest_routes = guest_result.get("guest_routes")
                        guest_routes_status = guest_result.get("guest_routes_status")
                        guest_routes_error = guest_result.get("guest_routes_error")
                        guest_connectivity = guest_result.get("guest_connectivity")
                        guest_connectivity_status = guest_result.get("guest_connectivity_status")
                        guest_dns_resolution = guest_result.get("guest_dns_resolution")
                    else:
                        guest_network = guest_result
                    guest_network_status = "collected"
            except TclError:
                guest_network_status = "credential_prompt_failed"
            except GuestQueryError as exc:
                guest_network_status = "read_failed"
                guest_network_error = str(exc)
            except (OSError, ValueError, RuntimeError):
                guest_network_status = "read_failed"
    match_guest_adapters(adapters, guest_network)

    result = {
        "success": True,
        "status": "vmx_found",
        "vmx_source": status,
        "vm_name": vm_name,
        "guest_ipv4": guest_ipv4,
        "guest_tools_state": guest_tools_state,
        "guest_network": guest_network,
        "guest_network_status": guest_network_status,
        "adapters": adapters,
        "host_networks": host_configuration["networks"],
        "host_network_sources_unavailable": host_configuration["sources_unavailable"],
    }
    if guest_network_error is not None:
        result["guest_network_error"] = guest_network_error
    if include_guest_routes:
        result["guest_routes"] = guest_routes
        result["guest_routes_status"] = guest_routes_status or guest_network_status
        if guest_routes_error is not None:
            result["guest_routes_error"] = guest_routes_error
    if include_guest_connectivity:
        result["guest_connectivity"] = guest_connectivity
        result["guest_connectivity_status"] = guest_connectivity_status or guest_network_status
    if include_guest_dns_resolution:
        result["guest_dns_resolution"] = guest_dns_resolution
        result["guest_dns_resolution_status"] = (
            guest_dns_resolution["status"] if guest_dns_resolution is not None else guest_network_status
        )
    return result
