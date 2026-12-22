//go:build !windows

package main

import (
	"os"
	"testing"
)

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
		accepted := mode.Perm()&0022 == 0
		if (err == nil) != accepted {
			t.Fatalf("mode %o acceptance = %v, want %v: %v", mode, err == nil, accepted, err)
		}
	}
}
