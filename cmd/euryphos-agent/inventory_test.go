package main

import (
	"net"
	"strings"
	"testing"
)

func TestNetworkInventoryIncludesStableContract(t *testing.T) {
	got := networkInventory()
	for _, key := range []string{"schema_version", "collection_status", "interfaces", "dns_servers", "dhcp_interfaces"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("network inventory is missing %q", key)
		}
	}
	if got["schema_version"] != 1 {
		t.Fatalf("unexpected network inventory schema version: %#v", got["schema_version"])
	}
	if _, ok := got["observed_at"]; ok {
		t.Fatal("volatile observation timestamps belong in the upload envelope, not the network payload")
	}
}

func TestClassifyInterface(t *testing.T) {
	tests := []struct {
		name string
		flags net.Flags
		want string
	}{
		{"lo", net.FlagLoopback, "loopback"},
		{"wlan0", 0, "wifi"},
		{"enp3s0", 0, "ethernet"},
		{"wg0", 0, "vpn_or_tunnel"},
		{"docker0", 0, "virtual_or_bridge"},
	}
	for _, test := range tests {
		if got := classifyInterface(test.name, test.flags); got != test.want {
			t.Errorf("classifyInterface(%q) = %q, want %q", test.name, got, test.want)
		}
	}
}

func TestStorageInventoryHasStableEnvelope(t *testing.T) {
	got := collectStorageInventory()
	for _, key := range []string{"schema_version", "collection_status", "disks", "volumes"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("storage inventory is missing %q: %#v", key, got)
		}
	}
}
func TestServiceInventoryHasStableEnvelope(t *testing.T) {
	got:=collectServicesInventory()
	for _,key:=range []string{"schema_version","collection_status","manager","services"} {
		if _,ok:=got[key];!ok { t.Fatalf("service inventory missing %q: %#v",key,got) }
	}
}
func TestValidateServiceControlAllowsOnlyTypedOperations(t *testing.T) {
	for _,operation:=range []string{"start","stop","restart","enable","disable"} {
		if err:=validateServiceControl("sshd.service",operation);err!=nil {
			t.Errorf("valid operation %q rejected: %v",operation,err)
		}
	}
	for _,name:=range []string{"", "../sshd", "--help", "sshd; touch /tmp/pwned", "systemctl", "SYSTEMCTL", "SystemCtl", "bad name", strings.Repeat("a",257)} {
		if err:=validateServiceControl(name,"start");err==nil {
			t.Errorf("unsafe service name %q was accepted",name)
		}
	}
	for _,operation:=range []string{"shell","exec","", "start;stop"} {
		if err:=validateServiceControl("sshd.service",operation);err==nil {
			t.Errorf("unsupported operation %q was accepted",operation)
		}
	}
}

func TestGPSCollectionDefaultsToDisabled(t *testing.T) {
	var cfg Config
	if cfg.Privacy.GPSCollectionEnabled {
		t.Fatal("GPS collection must default to disabled")
	}
}
