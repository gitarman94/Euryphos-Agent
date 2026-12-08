package signing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// TrustedInstructionKey represents one key already authenticated and pinned
// by the Agent's encrypted trust snapshot. This type is deliberately not
// populated from an instruction envelope.
type TrustedInstructionKey struct {
	KeyID             string
	Algorithm         string
	PublicKey         []byte
	FingerprintSHA256 string
	Status            string
}

type InstructionExpiryManifest struct {
	Version   int    `json:"version"`
	DeviceID  string `json:"device_id"`
	JobID     string `json:"job_id"`
	ClaimID   string `json:"claim_id"`
	ExpiresAt string `json:"expires_at"`
}

func CanonicalInstructionExpiry(manifest InstructionExpiryManifest) ([]byte, error) {
	if err := validateInstructionExpiryManifest(manifest); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("encode canonical instruction expiry manifest: %w", err)
	}
	return encoded, nil
}

// ParseInstructionExpiry accepts only one canonical, versioned JSON object.
// Duplicate fields, unknown fields, trailing data, alternate field order and
// noncanonical timestamp/JSON encodings are rejected.
func ParseInstructionExpiry(encoded []byte) (InstructionExpiryManifest, error) {
	if len(encoded) == 0 || len(encoded) > MaxManifestBytes {
		return InstructionExpiryManifest{}, fmt.Errorf("instruction expiry manifest size must be between 1 byte and %d bytes", MaxManifestBytes)
	}
	if err := rejectDuplicateJSONFields(encoded); err != nil {
		return InstructionExpiryManifest{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var manifest InstructionExpiryManifest
	if err := decoder.Decode(&manifest); err != nil {
		return InstructionExpiryManifest{}, fmt.Errorf("decode instruction expiry manifest: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return InstructionExpiryManifest{}, errors.New("instruction expiry manifest contains trailing JSON")
		}
		return InstructionExpiryManifest{}, fmt.Errorf("decode trailing instruction expiry data: %w", err)
	}
	canonical, err := CanonicalInstructionExpiry(manifest)
	if err != nil {
		return InstructionExpiryManifest{}, err
	}
	if !bytes.Equal(canonical, encoded) {
		return InstructionExpiryManifest{}, errors.New("instruction expiry manifest is not canonically encoded")
	}
	return manifest, nil
}

// VerifyInstructionExpiry verifies the exact canonical manifest bytes against
// the Agent's locally pinned trust set and the expected device/job/claim. The
// envelope key ID can only resolve to an existing active/retiring local key;
// it cannot introduce a public key or change the expected signature purpose.
func VerifyInstructionExpiry(encodedManifest, encodedSignature []byte, trustedKeys []TrustedInstructionKey,
	expectedDeviceID, expectedJobID, expectedClaimID string, now time.Time) (InstructionExpiryManifest, error) {
	manifest, _, err := VerifyInstructionExpirySignature(encodedManifest, encodedSignature, trustedKeys,
		expectedDeviceID, expectedJobID, expectedClaimID)
	if err != nil {
		return InstructionExpiryManifest{}, err
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, manifest.ExpiresAt)
	if err != nil || !now.UTC().Before(expiresAt) {
		return InstructionExpiryManifest{}, errors.New("instruction delivery has expired")
	}
	return manifest, nil
}

// VerifyInstructionExpirySignature verifies the exact canonical manifest,
// identity binding, signer status/fingerprint and ML-DSA signature without
// applying the deadline check. This is used only for an instruction that the
// Server has already durably accepted before expiry, so it can be re-verified
// after an Agent restart and still start after the delivery deadline.
func VerifyInstructionExpirySignature(encodedManifest, encodedSignature []byte, trustedKeys []TrustedInstructionKey,
	expectedDeviceID, expectedJobID, expectedClaimID string) (InstructionExpiryManifest, TrustedInstructionKey, error) {
	manifest, err := ParseInstructionExpiry(encodedManifest)
	if err != nil {
		return InstructionExpiryManifest{}, TrustedInstructionKey{}, err
	}
	if manifest.DeviceID != expectedDeviceID || manifest.JobID != expectedJobID || manifest.ClaimID != expectedClaimID {
		return InstructionExpiryManifest{}, TrustedInstructionKey{}, errors.New("instruction expiry manifest does not match the claimed device, job and claim")
	}
	detached, err := ParseSignature(encodedSignature)
	if err != nil {
		return InstructionExpiryManifest{}, TrustedInstructionKey{}, err
	}
	if detached.Purpose != PurposeInstruction {
		return InstructionExpiryManifest{}, TrustedInstructionKey{}, errors.New("instruction expiry signature has the wrong purpose")
	}

	var matched *TrustedInstructionKey
	for index := range trustedKeys {
		key := &trustedKeys[index]
		if key.KeyID != detached.KeyID {
			continue
		}
		if matched != nil {
			return InstructionExpiryManifest{}, TrustedInstructionKey{}, errors.New("local signer trust snapshot contains duplicate key IDs")
		}
		matched = key
	}
	if matched == nil {
		return InstructionExpiryManifest{}, TrustedInstructionKey{}, errors.New("instruction expiry signature key ID is not in the local trusted set")
	}
	if matched.Algorithm != Algorithm || (matched.Status != "active" && matched.Status != "retiring") {
		return InstructionExpiryManifest{}, TrustedInstructionKey{}, errors.New("instruction expiry signature key is not an active or retiring ML-DSA-87 key")
	}
	publicKey, err := ParsePublicKey(matched.PublicKey)
	if err != nil {
		return InstructionExpiryManifest{}, TrustedInstructionKey{}, fmt.Errorf("parse locally trusted instruction signer: %w", err)
	}
	digest := sha256.Sum256(matched.PublicKey)
	fingerprint := hex.EncodeToString(digest[:])
	if matched.FingerprintSHA256 != fingerprint {
		return InstructionExpiryManifest{}, TrustedInstructionKey{}, errors.New("local instruction signer fingerprint does not match its pinned public key")
	}
	if err := Verify(publicKey, matched.KeyID, PurposeInstruction, encodedManifest, detached); err != nil {
		return InstructionExpiryManifest{}, TrustedInstructionKey{}, err
	}
	return manifest, TrustedInstructionKey{
		KeyID: matched.KeyID, Algorithm: matched.Algorithm,
		PublicKey: append([]byte(nil), matched.PublicKey...),
		FingerprintSHA256: matched.FingerprintSHA256, Status: matched.Status,
	}, nil
}

func validateInstructionExpiryManifest(manifest InstructionExpiryManifest) error {
	if manifest.Version != 1 {
		return fmt.Errorf("unsupported instruction expiry manifest version %d", manifest.Version)
	}
	for field, value := range map[string]string{
		"device_id": manifest.DeviceID,
		"job_id": manifest.JobID,
		"claim_id": manifest.ClaimID,
	} {
		if value == "" || len(value) > 128 || bytes.TrimSpace([]byte(value)) == nil ||
			string(bytes.TrimSpace([]byte(value))) != value {
			return fmt.Errorf("instruction manifest %s must contain 1 to 128 non-whitespace bytes", field)
		}
		for _, character := range value {
			if character < 0x21 || character > 0x7e {
				return fmt.Errorf("instruction manifest %s contains a non-printable or non-ASCII character", field)
			}
		}
	}
	if len(manifest.ExpiresAt) == 0 || len(manifest.ExpiresAt) > 40 {
		return errors.New("instruction expiry timestamp must be canonical UTC RFC3339Nano ending in Z")
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, manifest.ExpiresAt)
	if err != nil || expiresAt.UTC().Format(time.RFC3339Nano) != manifest.ExpiresAt {
		return errors.New("instruction expiry timestamp must be canonical UTC RFC3339Nano ending in Z")
	}
	return nil
}

func rejectDuplicateJSONFields(encoded []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("read instruction expiry manifest: %w", err)
	}
	opening, ok := token.(json.Delim)
	if !ok || opening != '{' {
		return errors.New("instruction expiry manifest must be a JSON object")
	}
	seen := make(map[string]struct{}, 5)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("read instruction expiry field: %w", err)
		}
		name, ok := token.(string)
		if !ok {
			return errors.New("instruction expiry field name must be a string")
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("instruction expiry manifest contains duplicate field %q", name)
		}
		seen[name] = struct{}{}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return fmt.Errorf("read instruction expiry field %q: %w", name, err)
		}
	}
	token, err = decoder.Token()
	if err != nil {
		return fmt.Errorf("close instruction expiry manifest: %w", err)
	}
	closing, ok := token.(json.Delim)
	if !ok || closing != '}' {
		return errors.New("instruction expiry manifest is incomplete")
	}
	return nil
}
