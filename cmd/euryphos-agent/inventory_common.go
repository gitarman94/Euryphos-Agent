package main

import (
	"net"
	"os"
	"strings"
)

// networkInventory reports interface-local facts collected by the Go runtime.
// The server, not the endpoint, is authoritative for the peer/connecting IP.
func networkInventory() map[string]any {
	interfaces := make([]map[string]any, 0)
	all, err := net.Interfaces()
	if err == nil {
		for _, item := range all {
			addresses := make([]string, 0)
			if addrs, err := item.Addrs(); err == nil {
				for _, address := range addrs {
					addresses = append(addresses, address.String())
				}
			}
			status := "down"
			if item.Flags&net.FlagUp != 0 {
				status = "up"
			}
			interfaces = append(interfaces, map[string]any{
				"name": item.Name,
				"index": item.Index,
				"mtu": item.MTU,
				"mac_address": item.HardwareAddr.String(),
				"addresses": addresses,
				"flags": item.Flags.String(),
				"status": status,
				"connection_type": classifyInterface(item.Name, item.Flags),
			})
		}
	}
	dnsServers := []string{}
	if content, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "nameserver" {
				dnsServers = append(dnsServers, fields[1])
			}
		}
	}
	out := map[string]any{
		"schema_version": 1,
		"collection_status": "collected",
		"interfaces": interfaces,
		"dns_servers": dnsServers,
		"dhcp_interfaces": []map[string]any{},
	}
	// Platform-specific providers add facts not exposed consistently by net.Interface,
	// such as Windows DHCP server and lease data.
	for key, value := range platformNetworkFacts() {
		out[key] = value
	}
	if gateway := defaultGateway(); gateway != "" {
		out["default_gateway"] = gateway
	}
	return out
}

// classifyInterface classifies a network interface using its normalized properties.
func classifyInterface(name string, flags net.Flags) string {
	lower := strings.ToLower(name)
	switch {
	case flags&net.FlagLoopback != 0 || lower == "lo":
		return "loopback"
	case strings.HasPrefix(lower, "wl"), strings.Contains(lower, "wifi"), strings.Contains(lower, "wlan"):
		return "wifi"
	case strings.HasPrefix(lower, "tun"), strings.HasPrefix(lower, "tap"), strings.HasPrefix(lower, "wg"):
		return "vpn_or_tunnel"
	case strings.HasPrefix(lower, "br"), strings.HasPrefix(lower, "virbr"), strings.HasPrefix(lower, "docker"), strings.HasPrefix(lower, "veth"):
		return "virtual_or_bridge"
	case strings.HasPrefix(lower, "en"), strings.HasPrefix(lower, "eth"):
		return "ethernet"
	default:
		return "other"
	}
}
