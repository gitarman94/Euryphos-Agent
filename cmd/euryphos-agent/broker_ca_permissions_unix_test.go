//go:build !windows

package main

import (
	"os"
	"syscall"
	"testing"
)

type brokerCAFileInfoWithSys struct {
	os.FileInfo
	sys any
}

func (info brokerCAFileInfoWithSys) Sys() any {
	return info.sys
}

func makeBrokerCATestFileUntrusted(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
}

func TestBrokerCAFileUnixPermissions(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	path := writeBrokerCAFile(t, fixture.rootPEM)
	for _, mode := range []os.FileMode{0600, 0644, 0620, 0602, 0666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, err := loadDedicatedBrokerCAPool(path)
		if accepted := mode.Perm()&0022 == 0; (err == nil) != accepted {
			t.Fatalf("mode %o acceptance = %v, want %v: %v", mode, err == nil, accepted, err)
		}
	}
}

func TestBrokerCAFileOwnerMustBeTrusted(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	path := writeBrokerCAFile(t, fixture.rootPEM)
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		t.Fatal("test filesystem does not expose Unix owner metadata")
	}

	untrusted := *stat
	untrusted.Uid++
	if err := validateBrokerCAFilePermissions(file, brokerCAFileInfoWithSys{FileInfo: info, sys: &untrusted}); err == nil {
		t.Fatal("CA bundle owned by an unrelated user was accepted")
	}
	if os.Geteuid() != 0 {
		rootOwned := *stat
		rootOwned.Uid = 0
		if err := validateBrokerCAFilePermissions(file, brokerCAFileInfoWithSys{FileInfo: info, sys: &rootOwned}); err != nil {
			t.Fatalf("root-owned CA bundle was rejected: %v", err)
		}
	}
	if err := validateBrokerCAFilePermissions(file, brokerCAFileInfoWithSys{FileInfo: info, sys: nil}); err == nil {
		t.Fatal("CA bundle with unverifiable owner metadata was accepted")
	}
}
