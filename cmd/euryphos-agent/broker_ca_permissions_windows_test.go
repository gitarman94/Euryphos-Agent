//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func brokerCATestIdentity(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid
}

func TestBrokerCASecurityDescriptor(t *testing.T) {
	identity := brokerCATestIdentity(t)
	base := "O:" + identity.String() + "D:P(A;;FA;;;" + identity.String() + ")(A;;FA;;;SY)(A;;FA;;;BA)"
	cases := []struct {
		name, sddl string
		accept     bool
	}{
		{"trusted writers", base, true},
		{"public read", base + "(A;;FR;;;WD)", true},
		{"inherited trusted write", base + "(A;ID;FW;;;SY)", true},
		{"explicit public write", base + "(A;;FW;;;WD)", false},
		{"inherited public write", base + "(A;ID;FW;;;WD)", false},
		{"authenticated users write", base + "(A;;FW;;;AU)", false},
		{"users append", base + "(A;;0x4;;;BU)", false},
		{"write attributes", base + "(A;;0x100;;;WD)", false},
		{"write extended attributes", base + "(A;;0x10;;;WD)", false},
		{"delete", base + "(A;;SD;;;WD)", false},
		{"write DACL", base + "(A;;WD;;;WD)", false},
		{"write owner", base + "(A;;WO;;;WD)", false},
		{"generic write", base + "(A;;GW;;;WD)", false},
		{"generic all", base + "(A;;GA;;;WD)", false},
		{"deny does not excuse allow", base + "(D;;FW;;;WD)(A;;FW;;;WD)", false},
		{"untrusted owner", "O:WDD:P(A;;FA;;;SY)", false},
		{"null DACL", "O:" + identity.String() + "D:NO_ACCESS_CONTROL", false},
		{"missing DACL", "O:" + identity.String(), false},
		{"unknown conditional allow", base + "(XA;;FW;;;WD;(@User.fake == 1))", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateBrokerCASecurityDescriptor(sd, identity); (err == nil) != tc.accept {
				t.Fatalf("descriptor acceptance = %v, want %v: %v", err == nil, tc.accept, err)
			}
		})
	}
	if err := validateBrokerCASecurityDescriptor(nil, identity); err == nil {
		t.Fatal("missing descriptor accepted")
	}
}

func setBrokerCATestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	original, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	originalDACL, _, err := original.DACL()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, originalDACL, nil); err != nil {
			t.Errorf("restore temporary test DACL: %v", err)
		}
	})
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func makeBrokerCATestFileUntrusted(t *testing.T, path string) {
	t.Helper()
	identity := brokerCATestIdentity(t).String()
	setBrokerCATestDACL(t, path, "D:P(A;;FA;;;"+identity+")(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;WD)")
}

func TestBrokerCAFileRejectsActualUntrustedDACL(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	identity := brokerCATestIdentity(t).String()
	for _, inherited := range []bool{false, true} {
		name := "explicit"
		if inherited {
			name = "inherited"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "broker-ca.pem")
			if inherited {
				setBrokerCATestDACL(t, dir, "D:P(A;OICI;FA;;;"+identity+")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FW;;;WD)")
			}
			if err := os.WriteFile(path, fixture.rootPEM, 0600); err != nil {
				t.Fatal(err)
			}
			if !inherited {
				setBrokerCATestDACL(t, path, "D:P(A;;FA;;;"+identity+")(A;;FA;;;SY)(A;;FA;;;BA)(A;;WD;;;WD)")
			}
			if _, err := loadDedicatedBrokerCAPool(path); err == nil || !strings.Contains(err.Error(), "untrusted write or control access") {
				t.Fatalf("unsafe %s file DACL was not rejected: %v", name, err)
			}
		})
	}
}
