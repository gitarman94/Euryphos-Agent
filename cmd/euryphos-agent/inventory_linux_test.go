//go:build linux

package main

import "testing"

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
	got := parseOSRelease("ID=cachyos\\nVERSION_ID=rolling\\nPRETTY_NAME=\\"CachyOS\\"\\n")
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

func TestParseCPUInfo(t *testing.T) {
	fixture := "processor : 0\nmodel name : Example CPU\nvendor_id : ExampleVendor\nphysical id : 0\ncore id : 0\n\n" +
		"processor : 1\nmodel name : Example CPU\nvendor_id : ExampleVendor\nphysical id : 0\ncore id : 0\n\n" +
		"processor : 2\nmodel name : Example CPU\nvendor_id : ExampleVendor\nphysical id : 0\ncore id : 1\n"
	got := parseCPUInfo(fixture)
	if got["cpu_model"] != "Example CPU" {
		t.Fatalf("unexpected CPU model: %#v", got["model"])
	}
	if got["cpu_vendor"] != "ExampleVendor" {
		t.Fatalf("unexpected CPU vendor: %#v", got["vendor"])
	}
	if got["physical_cores"] != 2 {
		t.Fatalf("unexpected physical core count: %#v", got["physical_cores"])
	}
}
