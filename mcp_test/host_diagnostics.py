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


_DEFAULT_GATEWAYS_QUERY = """
$gateways = @(
    Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
    Where-Object {
        $_.InterfaceIndex -eq $index -and
        $_.DestinationPrefix -eq '0.0.0.0/0' -and
        $_.NextHop -ne '0.0.0.0'
    } |
    Select-Object -ExpandProperty NextHop
);
"""


_PROBE_ROUTE_QUERY = """
function Get-ProbeRouteStatus($target, $interfaceIndex) {
    $route = Find-NetRoute -RemoteIPAddress $target |
        Where-Object { $_.DestinationPrefix } |
        Select-Object -First 1
    if ($null -eq $route) { return 'route_unavailable' }
    if ($route.InterfaceIndex -ne $interfaceIndex) { return 'route_uses_other_adapter' }
    return 'route_selected'
}
"""


def get_default_gateway(if_index: int) -> dict:
    """Get IPv4 default gateways for a specified physical network adapter."""
    query = _DEFAULT_GATEWAYS_QUERY + """
[PSCustomObject]@{
    InterfaceIndex = $index
    DefaultGateways = $gateways
} | ConvertTo-Json -Compress
"""
    return _query_physical_adapter(if_index, "get_default_gateway", "gateway", query)


def test_gateway_connectivity(if_index: int) -> dict:
    """Test IPv4 default gateways on a physical adapter with ICMP. No reply does not prove the gateway is down."""
    query = _PROBE_ROUTE_QUERY + _DEFAULT_GATEWAYS_QUERY + """
$tests = @(foreach ($gateway in ($gateways | Select-Object -Unique)) {
    $test = [ordered]@{
        Gateway = $gateway
        Status = 'probe_failed'
        IcmpStatus = $null
        RoundTripTimeMs = $null
    }
    try {
        $test.Status = Get-ProbeRouteStatus $gateway $index
        if ($test.Status -eq 'route_selected') {
            $target = [System.Net.IPAddress]$gateway
            $ping = [System.Net.NetworkInformation.Ping]::new()
            try {
                $reply = $ping.Send($target, 1000)
            } finally {
                $ping.Dispose()
            }
            $test.IcmpStatus = $reply.Status.ToString()
            if ($reply.Status -eq 'Success' -and $target.Equals($reply.Address)) {
                $test.Status = 'reply'
                $test.RoundTripTimeMs = $reply.RoundtripTime
            } else {
                $test.Status = 'no_reply'
            }
        }
    } catch {
        $test.Status = 'probe_failed'
    }
    [PSCustomObject]$test
})

[PSCustomObject]@{
    InterfaceIndex = $index
    Status = if ($tests.Count -eq 0) { 'no_default_gateway' } else { 'checked' }
    GatewayTests = $tests
} | ConvertTo-Json -Depth 4 -Compress
"""
    return _query_physical_adapter(if_index, "test_gateway_connectivity", "gateway_connectivity", query)


def test_external_connectivity(if_index: int) -> dict:
    """Test IPv4 Internet reachability from a physical adapter using TCP to fixed public IPs, without DNS."""
    query = _PROBE_ROUTE_QUERY + """
$tests = @(foreach ($target in @('1.1.1.1', '8.8.8.8')) {
    $test = [ordered]@{
        Target = $target
        Port = 443
        Status = 'probe_failed'
        SocketError = $null
    }
    $client = $null
    try {
        $test.Status = Get-ProbeRouteStatus $target $index
        if ($test.Status -eq 'route_selected') {
            $client = [System.Net.Sockets.TcpClient]::new()
            $connection = $client.ConnectAsync([System.Net.IPAddress]$target, 443)
            $test.Status = if ($connection.Wait(2000)) { 'connected' } else { 'timed_out' }
        }
    } catch {
        $test.Status = 'probe_failed'
        $failure = $_.Exception.GetBaseException()
        if ($null -ne $client -and $failure -is [System.Net.Sockets.SocketException]) {
            $test.Status = 'connect_failed'
            $test.SocketError = $failure.SocketErrorCode.ToString()
        }
    } finally {
        if ($null -ne $client) { $client.Dispose() }
    }
    [PSCustomObject]$test
})

[PSCustomObject]@{
    InterfaceIndex = $index
    EndpointTests = $tests
} | ConvertTo-Json -Depth 4 -Compress
"""
    return _query_physical_adapter(if_index, "test_external_connectivity", "external_connectivity", query)


_DNS_SERVERS_QUERY = """
$dns = Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4
$servers = @($dns.ServerAddresses | Where-Object { $_ })
"""


def get_dns_configuration(if_index: int) -> dict:
    """Get IPv4 DNS server addresses for a specified physical network adapter."""
    query = _DNS_SERVERS_QUERY + """
[PSCustomObject]@{
    InterfaceIndex = $index
    DNSServers = $servers
} | ConvertTo-Json -Compress
"""
    return _query_physical_adapter(if_index, "get_dns_configuration", "dns", query)


def test_dns_resolution(if_index: int) -> dict:
    """Query a fixed A record through the IPv4 DNS servers configured on a physical adapter."""
    query = _PROBE_ROUTE_QUERY + _DNS_SERVERS_QUERY + """
$queryName = 'example.com.'
$tests = @(foreach ($resolver in ($servers | Select-Object -Unique)) {
    $test = [ordered]@{
        Server = $resolver
        Status = 'probe_failed'
        IPv4Addresses = @()
        ErrorId = $null
    }
    try {
        $test.Status = Get-ProbeRouteStatus $resolver $index
        if ($test.Status -eq 'route_selected') {
            $test.Status = 'query_failed'
            $test.IPv4Addresses = @(
                Resolve-DnsName -Name $queryName -Type A -Server $resolver -DnsOnly -NoHostsFile -QuickTimeout |
                Where-Object { $_.Type -eq 'A' -and $_.Section -eq 'Answer' -and $_.IPAddress } |
                Select-Object -ExpandProperty IPAddress -Unique
            )
            $test.Status = if ($test.IPv4Addresses.Count -gt 0) { 'resolved' } else { 'no_a_record' }
        }
    } catch {
        $test.ErrorId = ($_.FullyQualifiedErrorId -split ',', 2)[0]
    }
    [PSCustomObject]$test
})

[PSCustomObject]@{
    InterfaceIndex = $index
    QueryName = $queryName
    Status = if ($tests.Count -eq 0) { 'no_dns_servers' } else { 'checked' }
    ServerTests = $tests
} | ConvertTo-Json -Depth 4 -Compress
"""
    return _query_physical_adapter(if_index, "test_dns_resolution", "dns_resolution", query)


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
