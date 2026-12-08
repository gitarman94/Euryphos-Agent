package signing

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestVerifyServerCompatibleMLDSA87Envelope(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema":1,"policy_id":"baseline-1","revision":7}`)
	const keyID = "release-key-2026"
	const purpose = PurposePolicy
	signature, err := privateKey.Sign(nil, manifest, &mldsa.Options{Context: signatureContext(keyID, purpose)})
	if err != nil {
		t.Fatal(err)
	}
	envelope := DetachedSignature{
		Version: SignatureVersion,
		Algorithm: Algorithm,
		KeyID: keyID,
		Purpose: purpose,
		Signature: base64.StdEncoding.EncodeToString(signature),
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSignature(encoded)
	if err != nil {
		t.Fatalf("parse server-compatible envelope: %v", err)
	}
	if err := Verify(privateKey.PublicKey(), keyID, purpose, manifest, parsed); err != nil {
		t.Fatalf("verify server-compatible signature: %v", err)
	}
	parsed.Signature = parsed.Signature[:8] + "\n" + parsed.Signature[8:]
	if err := Verify(privateKey.PublicKey(), keyID, purpose, manifest, parsed); err == nil {
		t.Fatal("non-canonical base64 signature was accepted")
	}
}

func TestVerifyRejectsModifiedManifestAndPurpose(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte("signed manifest")
	const keyID = "policy-key"
	const purpose = PurposePolicy
	signature, err := privateKey.Sign(nil, manifest, &mldsa.Options{Context: signatureContext(keyID, purpose)})
	if err != nil {
		t.Fatal(err)
	}
	detached := DetachedSignature{
		Version: SignatureVersion,
		Algorithm: Algorithm,
		KeyID: keyID,
		Purpose: purpose,
		Signature: base64.StdEncoding.EncodeToString(signature),
	}
	if err := Verify(privateKey.PublicKey(), keyID, purpose, []byte("modified manifest"), detached); err == nil {
		t.Fatal("modified manifest was accepted")
	}
	if err := Verify(privateKey.PublicKey(), keyID, PurposeInstruction, manifest, detached); err == nil {
		t.Fatal("signature was reused for a different purpose")
	}
	if err := Verify(privateKey.PublicKey(), "rotated-key", purpose, manifest, detached); err == nil {
		t.Fatal("signature with unexpected key identifier was accepted")
	}
}

func TestParseSignatureRejectsMalformedJSON(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "not object", data: `[]`},
		{name: "duplicate key", data: `{"version":1,"version":1,"algorithm":"ML-DSA-87","key_id":"k","purpose":"policy","signature":"x"}`},
		{name: "unknown field", data: `{"version":1,"algorithm":"ML-DSA-87","key_id":"k","purpose":"policy","signature":"x","extra":true}`},
		{name: "trailing value", data: `{"version":1,"algorithm":"ML-DSA-87","key_id":"k","purpose":"policy","signature":"x"} {}`},
		{name: "missing field", data: `{"version":1,"algorithm":"ML-DSA-87","key_id":"k","purpose":"policy"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParseSignature([]byte(test.data)); err == nil {
				t.Fatal("malformed signature JSON was accepted")
			}
		})
	}
}

func TestParseSignatureRejectsOversizedEnvelope(t *testing.T) {
	if _, err := ParseSignature([]byte(strings.Repeat("x", MaxSignatureEnvelopeSize+1))); err == nil {
		t.Fatal("oversized signature envelope was accepted")
	}
}

func TestVerifyRejectsUnsupportedKeyAndAlgorithm(t *testing.T) {
	nonPQKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(nonPQKey.PublicKey(), "policy-key", PurposePolicy, []byte("manifest"), DetachedSignature{}); err == nil || !strings.Contains(err.Error(), Algorithm) {
		t.Fatalf("Verify error = %v, want explicit %s parameter error", err, Algorithm)
	}
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(privateKey.PublicKey(), "policy-key", PurposePolicy, []byte("manifest"), DetachedSignature{Version: 1, Algorithm: "Ed25519"}); err == nil {
		t.Fatal("unsupported signature algorithm was accepted")
	}
}


func TestParsePublicKeyRequiresExactMLDSA87Encoding(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePublicKey(privateKey.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("parse valid ML-DSA-87 public key: %v", err)
	}
	if !parsed.Equal(privateKey.PublicKey()) {
		t.Fatal("parsed public key differs from original")
	}
	encoded := privateKey.PublicKey().Bytes()
	if _, err := ParsePublicKey(encoded[:len(encoded)-1]); err == nil {
		t.Fatal("truncated public key was accepted")
	}
}
