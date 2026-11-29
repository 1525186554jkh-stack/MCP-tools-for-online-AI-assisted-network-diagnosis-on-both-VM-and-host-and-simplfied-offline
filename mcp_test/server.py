import asyncio
import ipaddress
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock
from mcp.server import MCPServer

mcp = MCPServer("troublest")
LOG_FILE = Path(__file__).parent / "logs" / "log o.jsonl"
VMX_MEMORY_FILE = Path(__file__).with_name("vmx_paths.json")
VMX_PICKER_LOCK = Lock()
VMWARE_DEFAULT_NETWORKS = {"bridged": "VMnet0", "hostonly": "VMnet1", "nat": "VMnet8"}

def read_vmx_adapters(vmx_path: Path) -> list[dict]:
    text = vmx_path.read_text(encoding="utf-8-sig", errors="replace")
    pattern = (
        r'(?im)^[ \t]*ethernet(\d+)\.(present|connectiontype|vnet|displayname|startconnected)'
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
        result.append({
            "adapter_id": f"ethernet{index}",
            "mode": mode,
            "configured_vmnet": configured_vmnet,
            "connect_at_power_on": {"true": True, "false": False}.get(start_connected),
        })

    return result

def record_operation(tool: str, success: bool):
    LOG_FILE.parent.mkdir(exist_ok=True)

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "success": success
    }

    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")

def run_powershell_json(command: str):
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    if result.returncode != 0:
        raise RuntimeError("PowerShell command failed")

    return json.loads(result.stdout)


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
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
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
            text=True,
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
    if not path.is_absolute() or path.suffix.lower() != ".vmx" or not path.is_file():
        return None, "vmx_unavailable"
    return path, "selected"


def save_vmx_paths(paths: dict[str, str]) -> None:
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
            paths = json.loads(VMX_MEMORY_FILE.read_text(encoding="utf-8-sig"))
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
            if path.is_absolute() and path.suffix.lower() == ".vmx" and path.is_file():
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


@mcp.tool()
async def diagnose_vm_network(vm_name: str, guest_ipv4: str | None = None) -> dict:
    """Read a VMware VM's adapter configuration and the host's VMware networks."""
    vm_name = vm_name.strip()
    if not vm_name or "\x00" in vm_name:
        return {"success": False, "error": "invalid_vm_name"}

    if guest_ipv4 is not None:
        try:
            guest_ipv4 = str(ipaddress.IPv4Address(guest_ipv4.strip()))
        except ipaddress.AddressValueError:
            return {"success": False, "error": "invalid_guest_ipv4"}

    vmx_path, status = await asyncio.to_thread(get_vmware_vmx, vm_name)
    if vmx_path is None:
        return {"success": False, "error": status}
    try:
        adapters = await asyncio.to_thread(read_vmx_adapters, vmx_path)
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

    return {
        "success": True,
        "status": "vmx_found",
        "vmx_source": status,
        "vm_name": vm_name,
        "guest_ipv4": guest_ipv4,
        "adapters": adapters,
        "host_networks": host_configuration["networks"],
        "host_network_sources_unavailable": host_configuration["sources_unavailable"],
    }

@mcp.tool()
def get_network_adapters() -> dict:
    """Get local Windows network adapter info."""

    command = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$fields = @(
    'Name', 'ifIndex', 'InterfaceDescription', 'Status', 'LinkSpeed',
    'DriverVersionString', 'DriverProvider'
)
$adapters = @(Get-NetAdapter -Physical | Select-Object -Property $fields)
ConvertTo-Json -InputObject $adapters -Depth 4 -Compress
"""
    try:
        adapters = run_powershell_json(command)
        record_operation("get_network_adapters", True)

        return {
            "success": True,
            "adapters": adapters
        }

    except (OSError, ValueError, RuntimeError,
            subprocess.TimeoutExpired) as exc:
        record_operation("get_network_adapters", False)

        return {
            "success": False,
            "error": type(exc).__name__,
            "adapters": []
        }

@mcp.tool()
def get_adapter_ipv4(if_index: int) -> dict:
    """Get the IPv4 addresses of one Windows network adapter."""
    if type(if_index) is not int or not 1 <= if_index <= 4294967295:
        return {"success": False, "error": "invalid_interface_index"}

    command = f"$index = {if_index}\n" + """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$adapter = Get-NetAdapter -Physical | Where-Object { $_.ifIndex -eq $index }
if (-not $adapter) {
    @{ success = $false; error = 'adapter_not_found' } | ConvertTo-Json -Compress
    return
}

$addresses = @(Get-NetIPAddress |
    Where-Object { $_.InterfaceIndex -eq $index -and $_.AddressFamily -eq 'IPv4' } |
    Select-Object IPAddress, PrefixLength)

@{ success = $true; IPv4 = $addresses } | ConvertTo-Json -Depth 4 -Compress
"""
    try:
        response = run_powershell_json(command)
        for address in response.get("IPv4", []):
            prefix = address["PrefixLength"]
            address["SubnetMask"] = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        response = {"success": False, "error": type(exc).__name__}

    record_operation("get_adapter_ipv4", response["success"])
    return response


@mcp.tool()
def get_dhcp_configuration(if_index: int) -> dict:
    """Get IPv4 DHCP configuration for a specified physical network adapter."""

    if type(if_index) is not int or if_index <= 0:
        return {
            "success": False,
            "error": "Invalid interface index"
        }

    command = f"""
    $ErrorActionPreference = 'Stop';
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8;

    if ((Get-NetAdapter -Physical).ifIndex -notcontains {if_index}) {{
        throw "Physical network adapter not found"
    }}

    $interface = Get-NetIPInterface `
        -InterfaceIndex {if_index} -AddressFamily IPv4;

    $config = Get-CimInstance `
        -ClassName Win32_NetworkAdapterConfiguration `
        -Filter "InterfaceIndex = {if_index}";

    [PSCustomObject]@{{
        InterfaceIndex = $interface.InterfaceIndex
        DHCPStatus = $interface.Dhcp.ToString()
        DHCPServer = $config.DHCPServer
    }} | ConvertTo-Json -Compress
    """

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15
        )

        if result.returncode != 0:
            raise RuntimeError("DHCP query failed")

        data = json.loads(result.stdout.strip())

        record_operation("get_dhcp_configuration", True)

        return {
            "success": True,
            "dhcp": data
        }

    except (OSError, ValueError, RuntimeError,
            subprocess.TimeoutExpired) as exc:

        record_operation("get_dhcp_configuration", False)

        return {
            "success": False,
            "error": type(exc).__name__
        }


@mcp.tool()
def get_default_gateway(if_index: int) -> dict:
    """Get IPv4 default gateways for a specified physical network adapter."""

    if type(if_index) is not int or if_index <= 0:
        return {
            "success": False,
            "error": "Invalid interface index"
        }

    command = f"""
    $ErrorActionPreference = 'Stop';
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8;

    if ((Get-NetAdapter -Physical).ifIndex -notcontains {if_index}) {{
        throw "Physical network adapter not found"
    }}

    $gateways = @(
        Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
        Where-Object {{
            $_.InterfaceIndex -eq {if_index} -and
            $_.DestinationPrefix -eq '0.0.0.0/0' -and
            $_.NextHop -ne '0.0.0.0'
        }} |
        Select-Object -ExpandProperty NextHop
    );

    [PSCustomObject]@{{
        InterfaceIndex = {if_index}
        DefaultGateways = $gateways
    }} | ConvertTo-Json -Compress
    """

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15
        )

        if result.returncode != 0:
            raise RuntimeError("Gateway query failed")

        data = json.loads(result.stdout.strip())

        record_operation("get_default_gateway", True)

        return {
            "success": True,
            "gateway": data
        }

    except (OSError, ValueError, RuntimeError,
            subprocess.TimeoutExpired) as exc:

        record_operation("get_default_gateway", False)

        return {
            "success": False,
            "error": type(exc).__name__
        }


@mcp.tool()
def get_dns_configuration(if_index: int) -> dict:
    """Get IPv4 DNS server addresses for a specified physical network adapter."""

    if type(if_index) is not int or if_index <= 0:
        return {
            "success": False,
            "error": "Invalid interface index"
        }

    command = f"""
    $ErrorActionPreference = 'Stop';
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8;

    if ((Get-NetAdapter -Physical).ifIndex -notcontains {if_index}) {{
        throw "Physical network adapter not found"
    }}

    $dns = Get-DnsClientServerAddress `
        -InterfaceIndex {if_index} -AddressFamily IPv4;

    [PSCustomObject]@{{
        InterfaceIndex = {if_index}
        DNSServers = @($dns.ServerAddresses | Where-Object {{ $_ }})
    }} | ConvertTo-Json -Compress
    """

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15
        )

        if result.returncode != 0:
            raise RuntimeError("DNS query failed")

        data = json.loads(result.stdout.strip())

        record_operation("get_dns_configuration", True)

        return {
            "success": True,
            "dns": data
        }

    except (OSError, ValueError, RuntimeError,
            subprocess.TimeoutExpired) as exc:

        record_operation("get_dns_configuration", False)

        return {
            "success": False,
            "error": type(exc).__name__
        }


@mcp.tool()
def get_routing_information(if_index: int) -> dict:
    """Get active IPv4 routes for a specified physical network adapter."""

    if type(if_index) is not int or if_index <= 0:
        return {
            "success": False,
            "error": "Invalid interface index"
        }

    command = f"""
    $ErrorActionPreference = 'Stop';
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8;

    if ((Get-NetAdapter -Physical).ifIndex -notcontains {if_index}) {{
        throw "Physical network adapter not found"
    }}

    $routes = @(
        Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
        Where-Object {{ $_.InterfaceIndex -eq {if_index} }} |
        Select-Object DestinationPrefix, NextHop,
        RouteMetric, InterfaceMetric
    );

    [PSCustomObject]@{{
        InterfaceIndex = {if_index}
        Routes = $routes
    }} | ConvertTo-Json -Depth 5 -Compress
    """

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15
        )

        if result.returncode != 0:
            raise RuntimeError("Routing query failed")

        data = json.loads(result.stdout.strip())

        record_operation("get_routing_information", True)

        return {
            "success": True,
            "routing": data
        }

    except (OSError, ValueError, RuntimeError,
            subprocess.TimeoutExpired) as exc:

        record_operation("get_routing_information", False)

        return {
            "success": False,
            "error": type(exc).__name__
        }


if __name__ == "__main__":
    mcp.run()
