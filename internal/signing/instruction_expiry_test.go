package signing

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/base64"
	"errors"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestVerifyInstructionExpiryAcceptsPinnedActiveAndRetiringKeys(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil { t.Fatal(err) }
	manifest := InstructionExpiryManifest{
		Version: 1, DeviceID: "device_123", JobID: "job-123", ClaimID: "claim-123",
		ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
	}
	encodedManifest, err := CanonicalInstructionExpiry(manifest)
	if err != nil { t.Fatal(err) }
	detached, err := signForAgentTest(privateKey, "server-key-a", encodedManifest)
	if err != nil { t.Fatal(err) }
	envelope, err := json.Marshal(detached)
	if err != nil { t.Fatal(err) }
	publicKey := privateKey.PublicKey().Bytes()
	fingerprint := sha256.Sum256(publicKey)
	trusted := []TrustedInstructionKey{{
		KeyID: "server-key-a", Algorithm: Algorithm, PublicKey: publicKey,
		FingerprintSHA256: hex.EncodeToString(fingerprint[:]), Status: "retiring",
	}}
	got, err := VerifyInstructionExpiry(encodedManifest, envelope, trusted,
		manifest.DeviceID, manifest.JobID, manifest.ClaimID, now)
	if err != nil { t.Fatalf("valid instruction expiry rejected: %v", err) }
	if got != manifest { t.Fatalf("verified manifest mismatch: got %+v want %+v", got, manifest) }
}

func TestVerifyInstructionExpiryRejectsExpiredOrMismatchedClaims(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil { t.Fatal(err) }
	manifest := InstructionExpiryManifest{
		Version: 1, DeviceID: "device_123", JobID: "job-123", ClaimID: "claim-123",
		ExpiresAt: now.Format(time.RFC3339Nano),
	}
	encoded, err := CanonicalInstructionExpiry(manifest)
	if err != nil { t.Fatal(err) }
	detached, err := signForAgentTest(privateKey, "server-key-a", encoded)
	if err != nil { t.Fatal(err) }
	envelope, _ := json.Marshal(detached)
	publicKey := privateKey.PublicKey().Bytes()
	fingerprint := sha256.Sum256(publicKey)
	trusted := []TrustedInstructionKey{{KeyID:"server-key-a",Algorithm:Algorithm,PublicKey:publicKey,FingerprintSHA256:hex.EncodeToString(fingerprint[:]),Status:"active"}}

	if _, err := VerifyInstructionExpiry(encoded,envelope,trusted,manifest.DeviceID,manifest.JobID,manifest.ClaimID,now); err == nil {
		t.Fatal("manifest expired exactly at its boundary but was accepted")
	}
	for _, expected := range []struct{device,job,claim string}{
		{"device_other","job-123","claim-123"},
		{"device_123","job-other","claim-123"},
		{"device_123","job-123","claim-other"},
	} {
		if _, err := VerifyInstructionExpiry(encoded,envelope,trusted,expected.device,expected.job,expected.claim,now.Add(-time.Second)); err == nil {
			t.Errorf("accepted manifest with mismatched expected identity: %+v",expected)
		}
	}
}

func TestVerifyInstructionExpiryRejectsUntrustedRevokedWrongPurposeAndTamperedKeys(t *testing.T) {
	now := time.Now().UTC()
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil { t.Fatal(err) }
	manifest := InstructionExpiryManifest{Version:1,DeviceID:"device_123",JobID:"job-123",ClaimID:"claim-123",ExpiresAt:now.Add(time.Hour).Format(time.RFC3339Nano)}
	encoded, err := CanonicalInstructionExpiry(manifest)
	if err != nil { t.Fatal(err) }
	detached, err := signForAgentTest(privateKey,"server-key-a",encoded)
	if err != nil { t.Fatal(err) }
	envelope, _ := json.Marshal(detached)
	publicKey := privateKey.PublicKey().Bytes()
	digest := sha256.Sum256(publicKey)
	good := TrustedInstructionKey{KeyID:"server-key-a",Algorithm:Algorithm,PublicKey:publicKey,FingerprintSHA256:hex.EncodeToString(digest[:]),Status:"active"}

	if _,err:=VerifyInstructionExpiry(encoded,envelope,nil,manifest.DeviceID,manifest.JobID,manifest.ClaimID,now);err==nil{
		t.Fatal("accepted a signer absent from the local trust set")
	}
	revoked:=good;revoked.Status="revoked"
	if _,err:=VerifyInstructionExpiry(encoded,envelope,[]TrustedInstructionKey{revoked},manifest.DeviceID,manifest.JobID,manifest.ClaimID,now);err==nil{
		t.Fatal("accepted a revoked signer")
	}
	badFingerprint:=good;badFingerprint.FingerprintSHA256=strings.Repeat("0",64)
	if _,err:=VerifyInstructionExpiry(encoded,envelope,[]TrustedInstructionKey{badFingerprint},manifest.DeviceID,manifest.JobID,manifest.ClaimID,now);err==nil{
		t.Fatal("accepted a signer with a mismatched pinned fingerprint")
	}
	wrongPurpose:=detached;wrongPurpose.Purpose=PurposePolicy
	wrongEnvelope,_:=json.Marshal(wrongPurpose)
	if _,err:=VerifyInstructionExpiry(encoded,wrongEnvelope,[]TrustedInstructionKey{good},manifest.DeviceID,manifest.JobID,manifest.ClaimID,now);err==nil{
		t.Fatal("accepted wrong signature purpose")
	}
	changed:=strings.Replace(string(encoded),"job-123","job-456",1)
	if _,err:=VerifyInstructionExpiry([]byte(changed),envelope,[]TrustedInstructionKey{good},manifest.DeviceID,"job-456",manifest.ClaimID,now);err==nil{
		t.Fatal("accepted tampered manifest bytes")
	}
}

func TestParseInstructionExpiryRejectsAmbiguousJSON(t *testing.T) {
	valid := `{"version":1,"device_id":"device_123","job_id":"job-123","claim_id":"claim-123","expires_at":"2026-12-09T12:30:00Z"}`
	cases:=[]string{
		strings.Replace(valid,`"version":1`,`"version":1,"version":1`,1),
		strings.TrimSuffix(valid,"}")+`, "unknown":true}`,
		strings.Replace(valid,`"expires_at":"2026-12-09T12:30:00Z"`,`"expires_at":"2026-12-09T12:30:00+00:00"`,1),
		valid+" {}",
		strings.Replace(valid,`"device_id":"device_123"`,`"device_id":"device_123", "extra":"x"`,1),
	}
	for i, encoded:=range cases {
		if _,err:=ParseInstructionExpiry([]byte(encoded));err==nil{
			t.Errorf("ambiguous/invalid manifest %d was accepted",i)
		}
	}
}

func signForAgentTest(privateKey *mldsa.PrivateKey, keyID string, manifest []byte) (DetachedSignature, error) {
	if privateKey == nil {
		return DetachedSignature{}, errors.New("test signing key is nil")
	}
	signature, err := privateKey.Sign(nil, manifest, &mldsa.Options{Context: signatureContext(keyID, PurposeInstruction)})
	if err != nil {
		return DetachedSignature{}, err
	}
	return DetachedSignature{
		Version: SignatureVersion, Algorithm: Algorithm, KeyID: keyID,
		Purpose: PurposeInstruction, Signature: base64.StdEncoding.EncodeToString(signature),
	}, nil
}
