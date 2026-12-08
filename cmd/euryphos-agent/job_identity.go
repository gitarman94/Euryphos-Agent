package main

import (
	"errors"
	"strings"
)

// validateJobIdentity constrains identifiers received from the Server before
// persistence or use in API paths and NATS job messages. Job IDs are opaque
// single-segment identifiers; claim IDs use canonical UUID text layout.
func validateJobIdentity(jobID, claimID string) error {
	if len(jobID) == 0 || len(jobID) > 128 {
		return errors.New("job ID must contain 1 to 128 characters")
	}
	for _, r := range jobID {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_') {
			return errors.New("job ID contains characters outside the permitted path-segment alphabet")
		}
	}
	if len(claimID) != 36 || claimID[8] != '-' || claimID[13] != '-' ||
		claimID[18] != '-' || claimID[23] != '-' {
		return errors.New("delivery claim ID must use the canonical 36-character UUID layout")
	}
	for i, r := range claimID {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return errors.New("delivery claim ID must contain only hexadecimal UUID characters")
		}
	}
	if strings.EqualFold(claimID, "00000000-0000-0000-0000-000000000000") {
		return errors.New("delivery claim ID must not be the nil UUID")
	}
	return nil
}
