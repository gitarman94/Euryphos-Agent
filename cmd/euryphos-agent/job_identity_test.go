package main

import "testing"

func TestValidateJobIdentityAcceptsSafeIdentifiers(t *testing.T) {
	for _, test := range []struct{ job, claim string }{
		{"job-retry", "12345678-1234-4234-8234-123456789abc"},
		{"job_123", "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF"},
		{"123e4567-e89b-12d3-a456-426614174000", "123e4567-e89b-12d3-a456-426614174001"},
	} {
		if err := validateJobIdentity(test.job, test.claim); err != nil {
			t.Errorf("validateJobIdentity(%q, %q): %v", test.job, test.claim, err)
		}
	}
}

func TestValidateJobIdentityRejectsPathAndMalformedClaimValues(t *testing.T) {
	validClaim := "12345678-1234-4234-8234-123456789abc"
	for _, test := range []struct{ name, job, claim string }{
		{"empty job", "", validClaim},
		{"path separator", "../admin", validClaim},
		{"encoded separator", "%2fadmin", validClaim},
		{"query delimiter", "job?next=admin", validClaim},
		{"fragment delimiter", "job#fragment", validClaim},
		{"backslash", "job\\admin", validClaim},
		{"overlong job", string(make([]byte, 129)), validClaim},
		{"short claim", "job-1", "12345678-1234-4234-8234"},
		{"bad claim separator", "job-1", "12345678_1234-4234-8234-123456789abc"},
		{"non-hex claim", "job-1", "12345678-1234-4234-8234-123456789abz"},
		{"nil claim", "job-1", "00000000-0000-0000-0000-000000000000"},
		{"uppercase nil claim", "job-1", "00000000-0000-0000-0000-000000000000"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateJobIdentity(test.job, test.claim); err == nil {
				t.Fatalf("validateJobIdentity(%q, %q) unexpectedly succeeded", test.job, test.claim)
			}
		})
	}
}
