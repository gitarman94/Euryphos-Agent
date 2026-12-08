// Package signing verifies Euryphos purpose-bound ML-DSA-87 manifest signatures.
package signing

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	Algorithm                = "ML-DSA-87"
	SignatureVersion         = 1
	SignatureSize            = mldsa.MLDSA87SignatureSize
	MaxManifestBytes         = 1 << 20
	MaxSignatureEnvelopeSize = 8 << 10
	maxKeyIDBytes            = 64
	signatureContextTag      = "euryphos"
)

type Purpose string

const (
	PurposePolicy          Purpose = "policy"
	PurposeInstruction     Purpose = "instruction"
	PurposeUpdateManifest  Purpose = "update-manifest"
	PurposeReleaseManifest Purpose = "release-manifest"
)

// DetachedSignature is the wire-compatible envelope emitted by the Server.
type DetachedSignature struct {
	Version   int     `json:"version"`
	Algorithm string  `json:"algorithm"`
	KeyID     string  `json:"key_id"`
	Purpose   Purpose `json:"purpose"`
	Signature string  `json:"signature"`
}

// ParseSignature parses one strict JSON signature envelope. Unknown fields,
// trailing JSON values and duplicate top-level fields are rejected.
func ParseSignature(encoded []byte) (DetachedSignature, error) {
	if len(encoded) == 0 || len(encoded) > MaxSignatureEnvelopeSize {
		return DetachedSignature{}, fmt.Errorf("signature envelope size must be between 1 byte and %d bytes", MaxSignatureEnvelopeSize)
	}
	if err := rejectDuplicateFields(encoded); err != nil {
		return DetachedSignature{}, err
	}

	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var detached DetachedSignature
	if err := decoder.Decode(&detached); err != nil {
		return DetachedSignature{}, fmt.Errorf("decode signature envelope: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return DetachedSignature{}, errors.New("signature envelope contains trailing JSON")
		}
		return DetachedSignature{}, fmt.Errorf("decode trailing signature data: %w", err)
	}
	return detached, nil
}

// Verify checks the exact manifest bytes against a caller-selected trusted
// public key, expected key identifier, and expected purpose. Envelope metadata
// never selects a key or determines the verification purpose.
func Verify(publicKey *mldsa.PublicKey, expectedKeyID string, expectedPurpose Purpose, manifest []byte, detached DetachedSignature) error {
	if publicKey == nil {
		return errors.New("ML-DSA public key is required")
	}
	if publicKey.Parameters().String() != Algorithm {
		return fmt.Errorf("verification key must use %s", Algorithm)
	}
	if err := validateInputs(expectedKeyID, expectedPurpose, manifest); err != nil {
		return err
	}
	if detached.Version != SignatureVersion {
		return fmt.Errorf("unsupported signature envelope version %d", detached.Version)
	}
	if detached.Algorithm != Algorithm {
		return fmt.Errorf("unsupported signature algorithm %q", detached.Algorithm)
	}
	if detached.KeyID != expectedKeyID {
		return errors.New("signature key identifier does not match the expected trusted key")
	}
	if detached.Purpose != expectedPurpose {
		return errors.New("signature purpose does not match the expected purpose")
	}

	signature, err := base64.StdEncoding.Strict().DecodeString(detached.Signature)
	if err != nil {
		return fmt.Errorf("decode detached signature: %w", err)
	}
	if len(signature) != SignatureSize {
		return fmt.Errorf("invalid %s signature length: got %d, want %d", Algorithm, len(signature), SignatureSize)
	}
	if base64.StdEncoding.EncodeToString(signature) != detached.Signature {
		return errors.New("detached signature is not canonical base64")
	}
	context := signatureContext(expectedKeyID, expectedPurpose)
	if err := mldsa.Verify(publicKey, manifest, signature, &mldsa.Options{Context: context}); err != nil {
		return fmt.Errorf("verify %s %s manifest: %w", Algorithm, expectedPurpose, err)
	}
	return nil
}

func validateInputs(keyID string, purpose Purpose, manifest []byte) error {
	if len(keyID) == 0 || len(keyID) > maxKeyIDBytes {
		return fmt.Errorf("key identifier must contain 1 to %d bytes", maxKeyIDBytes)
	}
	for _, r := range keyID {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r)) {
			return errors.New("key identifier contains an unsupported character")
		}
	}
	switch purpose {
	case PurposePolicy, PurposeInstruction, PurposeUpdateManifest, PurposeReleaseManifest:
	default:
		return fmt.Errorf("unsupported manifest signature purpose %q", purpose)
	}
	if len(manifest) == 0 || len(manifest) > MaxManifestBytes {
		return fmt.Errorf("manifest size must be between 1 byte and %d bytes", MaxManifestBytes)
	}
	return nil
}

func signatureContext(keyID string, purpose Purpose) string {
	return signatureContextTag + "/v1/" + string(purpose) + "/" + keyID
}

func rejectDuplicateFields(encoded []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("read signature envelope: %w", err)
	}
	opening, ok := token.(json.Delim)
	if !ok || opening != '{' {
		return errors.New("signature envelope must be a JSON object")
	}
	seen := make(map[string]struct{}, 5)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("read signature envelope field: %w", err)
		}
		name, ok := token.(string)
		if !ok {
			return errors.New("signature envelope field name must be a string")
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("signature envelope contains duplicate field %q", name)
		}
		seen[name] = struct{}{}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return fmt.Errorf("read signature envelope field %q: %w", name, err)
		}
	}
	token, err = decoder.Token()
	if err != nil {
		return fmt.Errorf("close signature envelope: %w", err)
	}
	closing, ok := token.(json.Delim)
	if !ok || closing != '}' {
		return errors.New("signature envelope is not a complete JSON object")
	}
	if len(seen) != 5 {
		return errors.New("signature envelope must contain exactly five fields")
	}
	return nil
}


// ParsePublicKey constructs an ML-DSA-87 public key from its standard raw encoding.
// The caller must obtain the bytes from an independently trusted key-distribution path.
func ParsePublicKey(encoded []byte) (*mldsa.PublicKey, error) {
	if len(encoded) != mldsa.MLDSA87PublicKeySize {
		return nil, fmt.Errorf("ML-DSA-87 public key must be %d bytes", mldsa.MLDSA87PublicKeySize)
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), encoded)
	if err != nil {
		return nil, fmt.Errorf("parse ML-DSA-87 public key: %w", err)
	}
	return key, nil
}
