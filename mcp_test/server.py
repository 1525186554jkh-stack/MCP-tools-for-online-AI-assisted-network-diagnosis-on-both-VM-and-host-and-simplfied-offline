from mcp.server import MCPServer

from host_diagnostics import (
    get_adapter_ipv4,
    get_default_gateway,
    get_dhcp_configuration,
    get_dns_configuration,
    get_network_adapters,
    get_routing_information,
)
from vm_diagnostics import diagnose_vm_network

mcp = MCPServer("troublest")

# VMware virtual machine diagnostics
mcp.tool()(diagnose_vm_network)

# Windows host diagnostics
mcp.tool()(get_network_adapters)
mcp.tool()(get_adapter_ipv4)
mcp.tool()(get_dhcp_configuration)
mcp.tool()(get_default_gateway)
mcp.tool()(get_dns_configuration)
mcp.tool()(get_routing_information)

if __name__ == "__main__":
    mcp.run()
