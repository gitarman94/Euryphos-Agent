//go:build linux

package main

import (
	"testing"
	"time"
)

func TestParseMemInfo(t *testing.T) {
	got := parseMemInfo("MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n")
	if got["total_bytes"] != uint64(16384000*1024) {
		t.Fatalf("unexpected total memory: %#v", got["total_bytes"])
	}
	if got["available_bytes"] != uint64(8192000*1024) {
		t.Fatalf("unexpected available memory: %#v", got["available_bytes"])
	}
	if got["used_bytes"] != uint64(8192000*1024) {
		t.Fatalf("unexpected used memory: %#v", got["used_bytes"])
	}
}

func TestParseOSRelease(t *testing.T) {
	got := parseOSRelease("ID=cachyos\nVERSION_ID=rolling\n")
	if got["id"] != "cachyos" || got["version_id"] != "rolling" {
		t.Fatalf("unexpected distribution identity: %#v", got)
	}
}

func TestCollectLinuxDirectoryFacts(t *testing.T) {
	got := collectLinuxDirectoryFacts()
	if got == nil {
		t.Fatal("directory facts must return a map even when the host is not domain joined")
	}
}

func TestParseSystemdDHCPLeaseEstimatesExpiryFromFileTime(t *testing.T) {
	acquired := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	got := parseSystemdDHCPLease(7, "enp2s0", "ADDRESS=192.168.1.20\nSERVER_ADDRESS=192.168.1.1\nLIFETIME=86400\n", acquired)
	if got == nil {
		t.Fatal("expected DHCP lease data")
	}
	if got["dhcp_enabled"] != true || got["dhcp_server"] != "192.168.1.1" ||
		got["interface_index"] != 7 || got["name"] != "enp2s0" {
		t.Fatalf("unexpected DHCP lease fields: %#v", got)
	}
	if got["dhcp_lease_expires"] != "2026-11-26T10:00:00Z" || got["dhcp_lease_expiry_estimated"] != true {
		t.Fatalf("lease expiry estimate was not marked correctly: %#v", got)
	}
}

func TestParseSystemdDHCPLeaseDoesNotInventServer(t *testing.T) {
	got := parseSystemdDHCPLease(2, "eth0", "ADDRESS=192.168.1.20\nLIFETIME=3600\n", time.Now().UTC())
	if got != nil {
		t.Fatalf("lease without a server identifier should be ignored: %#v", got)
	}
}

func TestParseSysfsBoolPreservesUnknownValues(t *testing.T) {
	if parseSysfsBool("1") != true { t.Fatal("sysfs 1 must be true") }
	if parseSysfsBool("0") != false { t.Fatal("sysfs 0 must be false") }
	if parseSysfsBool("") != nil { t.Fatal("missing sysfs value must remain unknown") }
	if parseSysfsBool("unknown") != nil { t.Fatal("unexpected sysfs value must remain unknown") }
}

func TestParsePositiveIntAndMountEscapes(t *testing.T) {
	if got := parsePositiveInt("4096"); got != int64(4096) {
		t.Fatalf("parsed integer = %#v, want 4096", got)
	}
	if got := parsePositiveInt("0"); got != nil {
		t.Fatalf("zero block size should be unknown: %#v", got)
	}
	if got := parsePositiveInt("not-a-number"); got != nil {
		t.Fatalf("invalid block size should be unknown: %#v", got)
	}
	if got := decodeMountField("/media/My\\040Drive"); got != "/media/My Drive" {
		t.Fatalf("mount path escape decode = %q", got)
	}
}

func TestLinuxStorageInventoryHasStableShape(t *testing.T) {
	got := collectStorageInventory()
	if got["schema_version"] != 1 || got["collection_status"] != "collected" {
		t.Fatalf("unexpected storage inventory envelope: %#v", got)
	}
	if _, ok := got["disks"].([]map[string]any); !ok {
		t.Fatalf("disks should be a typed array: %#v", got["disks"])
	}
	if _, ok := got["volumes"].([]map[string]any); !ok {
		t.Fatalf("volumes should be a typed array: %#v", got["volumes"])
	}
}

func TestParseSystemdServices(t *testing.T) {
	unitFiles := "ssh.service enabled enabled\ncron.service static -\ndisabled.service disabled disabled\n"
	units := "ssh.service loaded active running OpenSSH server daemon\ncron.service loaded active running Regular background program processing daemon\n"
	got := parseSystemdServices(unitFiles,units)
	byName:=map[string]map[string]any{}
	for _,service:=range got {
		name,_:=service["name"].(string)
		byName[name]=service
	}
	if len(byName)!=3 { t.Fatalf("parsed %d services, want 3: %#v",len(byName),got) }
	if byName["ssh.service"]["active_state"]!="active" || byName["ssh.service"]["start_type"]!="enabled" {
		t.Fatalf("incorrect SSH service state: %#v",byName["ssh.service"])
	}
	if byName["disabled.service"]["start_type"]!="disabled" || byName["disabled.service"]["active_state"]!="" {
		t.Fatalf("disabled unit should still be inventory-visible: %#v",byName["disabled.service"])
	}
}

func TestParseCPUInfo(t *testing.T) {
	fixture := "processor : 0\nmodel name : Example CPU\nvendor_id : ExampleVendor\nphysical id : 0\ncore id : 0\n\n" +
		"processor : 1\nmodel name : Example CPU\nvendor_id : ExampleVendor\nphysical id : 0\ncore id : 0\n\n" +
		"processor : 2\nmodel name : Example CPU\nvendor_id : ExampleVendor\nphysical id : 0\ncore id : 1\n"
	got := parseCPUInfo(fixture)
	if got["cpu_model"] != "Example CPU" {
		t.Fatalf("unexpected CPU model: %#v", got["cpu_model"])
	}
	if got["cpu_vendor"] != "ExampleVendor" {
		t.Fatalf("unexpected CPU vendor: %#v", got["vendor"])
	}
	if got["physical_cores"] != 2 {
		t.Fatalf("unexpected physical core count: %#v", got["physical_cores"])
	}
}


func TestParseLinuxDirectoryFactsNormalizesADFacts(t *testing.T) {
	fixture := `[sssd]
domains = CORP

[domain/CORP]
id_provider = ad
ad_domain = CORP.EXAMPLE
ad_site = HQ
ldap_search_base = OU=Workstations,OU=Computers,DC=corp,DC=example
`
	got := parseLinuxDirectoryFacts(fixture, "")
	if got["directory_type"] != "active_directory" || got["directory_domain"] != "corp.example" {
		t.Fatalf("unexpected AD identity facts: %#v", got)
	}
	if got["organizational_unit"] != "Computers/Workstations" {
		t.Fatalf("OU path order differs from Windows: %#v", got["organizational_unit"])
	}
	if got["directory_site"] != "HQ" {
		t.Fatalf("directory site was not collected: %#v", got["directory_site"])
	}
}

func TestParseLinuxDirectoryFactsDerivesLDAPDomainFromDN(t *testing.T) {
	fixture := `id_provider = ldap
ldap_search_base = OU=Linux,OU=Servers,DC=corp,DC=example
`
	got := parseLinuxDirectoryFacts(fixture, "")
	if got["directory_type"] != "ldap" || got["directory_domain"] != "corp.example" {
		t.Fatalf("LDAP domain should be derived from DC components: %#v", got)
	}
	if got["organizational_unit"] != "Servers/Linux" {
		t.Fatalf("LDAP OU path should be root-first: %#v", got["organizational_unit"])
	}
}

func TestParseLinuxDirectoryFactsDoesNotInferProviderFromRealmName(t *testing.T) {
	got := parseLinuxDirectoryFacts("", "ipa.example")
	if got["directory_domain"] != "ipa.example" {
		t.Fatalf("realm domain was not retained: %#v", got)
	}
	if _, ok := got["directory_type"]; ok {
		t.Fatalf("directory type must remain unknown without provider facts: %#v", got)
	}
}


func TestParseLinuxDirectoryFactsDoesNotTreatShortSSSDNameAsDNSDomain(t *testing.T) {
	fixture := `[sssd]
domains = CORP

[domain/CORP]
id_provider = ad
`
	got := parseLinuxDirectoryFacts(fixture, "")
	if got["directory_type"] != "active_directory" {
		t.Fatalf("directory provider should still be identified: %#v", got)
	}
	if _, ok := got["directory_domain"]; ok {
		t.Fatalf("an unqualified SSSD alias must not be reported as a DNS domain: %#v", got["directory_domain"])
	}
}
