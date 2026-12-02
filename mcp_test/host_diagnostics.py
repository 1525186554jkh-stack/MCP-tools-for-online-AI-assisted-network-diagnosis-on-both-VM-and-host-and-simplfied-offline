import ipaddress
import json

from operation_log import record_operation
from powershell_runner import POWERSHELL_QUERY_ERRORS, run_powershell, run_powershell_json


_POWERSHELL_PREAMBLE = """$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
"""


def get_network_adapters() -> dict:
    """Get local Windows network adapter info."""

    command = _POWERSHELL_PREAMBLE + """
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

    except POWERSHELL_QUERY_ERRORS as exc:
        record_operation("get_network_adapters", False)

        return {
            "success": False,
            "error": type(exc).__name__,
            "adapters": []
        }


def get_adapter_ipv4(if_index: int) -> dict:
    """Get the IPv4 addresses of one Windows network adapter."""
    if type(if_index) is not int or not 1 <= if_index <= 4294967295:
        return {"success": False, "error": "invalid_interface_index"}

    command = _POWERSHELL_PREAMBLE + f"$index = {if_index}\n" + """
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
    except POWERSHELL_QUERY_ERRORS as exc:
        response = {"success": False, "error": type(exc).__name__}

    record_operation("get_adapter_ipv4", response["success"])
    return response


def _query_physical_adapter(
    if_index: int, tool_name: str, result_key: str, query: str
) -> dict:
    if type(if_index) is not int or if_index <= 0:
        return {"success": False, "error": "Invalid interface index"}

    command = (
        _POWERSHELL_PREAMBLE
        + f"$index = {if_index}\n"
        + """
if ((Get-NetAdapter -Physical).ifIndex -notcontains $index) {
    throw "Physical network adapter not found"
}
"""
        + query
    )
    try:
        output = run_powershell(command, errors="replace")
        data = json.loads(output.strip())
        record_operation(tool_name, True)
        return {"success": True, result_key: data}
    except POWERSHELL_QUERY_ERRORS as exc:
        record_operation(tool_name, False)
        return {"success": False, "error": type(exc).__name__}


def get_dhcp_configuration(if_index: int) -> dict:
    """Get IPv4 DHCP configuration for a specified physical network adapter."""
    query = """
$interface = Get-NetIPInterface `
    -InterfaceIndex $index -AddressFamily IPv4;

$config = Get-CimInstance `
    -ClassName Win32_NetworkAdapterConfiguration `
    -Filter "InterfaceIndex = $index";

[PSCustomObject]@{
    InterfaceIndex = $interface.InterfaceIndex
    DHCPStatus = $interface.Dhcp.ToString()
    DHCPServer = $config.DHCPServer
} | ConvertTo-Json -Compress
"""
    return _query_physical_adapter(if_index, "get_dhcp_configuration", "dhcp", query)


def get_default_gateway(if_index: int) -> dict:
    """Get IPv4 default gateways for a specified physical network adapter."""
    query = """
$gateways = @(
    Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
    Where-Object {
        $_.InterfaceIndex -eq $index -and
        $_.DestinationPrefix -eq '0.0.0.0/0' -and
        $_.NextHop -ne '0.0.0.0'
    } |
    Select-Object -ExpandProperty NextHop
);

[PSCustomObject]@{
    InterfaceIndex = $index
    DefaultGateways = $gateways
} | ConvertTo-Json -Compress
"""
    return _query_physical_adapter(if_index, "get_default_gateway", "gateway", query)


def get_dns_configuration(if_index: int) -> dict:
    """Get IPv4 DNS server addresses for a specified physical network adapter."""
    query = """
$dns = Get-DnsClientServerAddress `
    -InterfaceIndex $index -AddressFamily IPv4;

[PSCustomObject]@{
    InterfaceIndex = $index
    DNSServers = @($dns.ServerAddresses | Where-Object { $_ })
} | ConvertTo-Json -Compress
"""
    return _query_physical_adapter(if_index, "get_dns_configuration", "dns", query)


def get_routing_information(if_index: int) -> dict:
    """Get active IPv4 routes for a specified physical network adapter."""
    query = """
$routes = @(
    Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
    Where-Object { $_.InterfaceIndex -eq $index } |
    Select-Object DestinationPrefix, NextHop,
    RouteMetric, InterfaceMetric
);

[PSCustomObject]@{
    InterfaceIndex = $index
    Routes = $routes
} | ConvertTo-Json -Depth 5 -Compress
"""
    return _query_physical_adapter(if_index, "get_routing_information", "routing", query)
