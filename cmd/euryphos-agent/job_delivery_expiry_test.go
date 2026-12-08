package main

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/signing"
)

func TestVerifyNewDeliveryExpiryPersistsSignerKeyForPendingClaim(t *testing.T) {
	dir := makeSecureIdentityTestDir(t)
	configPath := filepath.Join(dir, "agent.json")
	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	trustedKey := instructionSigningTrustKeyForTest(t, "server-key-a", "active")
	trustedKey.PublicKeyBase64 = encodeMLDSAPublicKey(t, key.PublicKey().Bytes())
	trustedKey.FingerprintSHA256 = fingerprintMLDSAPublicKey(key.PublicKey().Bytes())
	snapshot := instructionSigningTrustSnapshot{
		ProtocolVersion: 1, DeviceID: "device_expiry_123",
		RetrievedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Keys: []instructionSigningTrustKey{trustedKey},
	}
	if err := journal.PutJSON(instructionSignerTrustJournalKey, snapshot); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	manifest := signing.InstructionExpiryManifest{
		Version: 1, DeviceID: "device_expiry_123", JobID: "job-expiry-1",
		ClaimID: "claim-expiry-1", ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
	}
	manifestBytes, err := signing.CanonicalInstructionExpiry(manifest)
	if err != nil {
		t.Fatal(err)
	}
	detached, err := signInstructionExpiryForAgentTest(key, "server-key-a", manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	signatureBytes, err := json.Marshal(detached)
	if err != nil {
		t.Fatal(err)
	}

	client := &Client{
		cfg: Config{
			DeviceID: "device_expiry_123",
			AgentAPIURL: "https://agent-api.example:8443",
			ServerCAFile: filepath.Join(dir, "server-ca.pem"),
		},
		journal: journal,
	}
	pinnedKey, err := client.verifyNewDeliveryExpiry(manifestBytes, signatureBytes,
		manifest.JobID, manifest.ClaimID, now)
	if err != nil {
		t.Fatalf("valid signed delivery rejected: %v", err)
	}
	pending := &PendingJob{
		ID: manifest.JobID, ClaimID: manifest.ClaimID, Phase: "received",
		DeliveryExpiryManifest: append([]byte(nil), manifestBytes...),
		DeliveryExpirySignature: append([]byte(nil), signatureBytes...),
		DeliverySignerKeyID: pinnedKey.KeyID,
		DeliverySignerPublicKey: append([]byte(nil), pinnedKey.PublicKey...),
		DeliverySignerFingerprint: pinnedKey.FingerprintSHA256,
		DeliverySignerStatus: pinnedKey.Status,
	}
	if err := client.verifyPendingDeliveryExpiry(pending, true); err != nil {
		t.Fatalf("persisted signed delivery did not re-verify before acceptance: %v", err)
	}

	var journalSnapshot instructionSigningTrustSnapshot
	found, err := journal.GetJSON(instructionSignerTrustJournalKey, &journalSnapshot)
	if err != nil || !found {
		t.Fatalf("trust snapshot found=%t error=%v", found, err)
	}
	if len(journalSnapshot.Keys) != 1 {
		t.Fatalf("unexpected encrypted signer trust state: %+v", journalSnapshot)
	}
}

func TestVerifyNewDeliveryExpiryRejectsMissingIndependentTrustOrExpiredManifest(t *testing.T) {
	dir := makeSecureIdentityTestDir(t)
	journal, err := openAgentStateJournal(filepath.Join(dir, "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	manifest := signing.InstructionExpiryManifest{
		Version: 1, DeviceID: "device_expiry_123", JobID: "job-expiry-2",
		ClaimID: "claim-expiry-2", ExpiresAt: time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano),
	}
	manifestBytes, err := signing.CanonicalInstructionExpiry(manifest)
	if err != nil {
		t.Fatal(err)
	}
	detached, err := signInstructionExpiryForAgentTest(key, "server-key-a", manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	signatureBytes, err := json.Marshal(detached)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		cfg: Config{DeviceID: manifest.DeviceID, AgentAPIURL: "https://agent-api.example:8443", ServerCAFile: filepath.Join(dir, "server-ca.pem")},
		journal: journal,
	}
	if _, err := client.verifyNewDeliveryExpiry(manifestBytes, signatureBytes, manifest.JobID, manifest.ClaimID, time.Now().UTC()); err == nil {
		t.Fatal("accepted a signed delivery without an installed trusted signer set")
	}

	trustedKey := instructionSigningTrustKeyForTest(t, "server-key-a", "active")
	trustedKey.PublicKeyBase64 = encodeMLDSAPublicKey(t, key.PublicKey().Bytes())
	trustedKey.FingerprintSHA256 = fingerprintMLDSAPublicKey(key.PublicKey().Bytes())
	if err := journal.PutJSON(instructionSignerTrustJournalKey, instructionSigningTrustSnapshot{
		ProtocolVersion: 1, DeviceID: manifest.DeviceID,
		RetrievedAt: time.Now().UTC().Format(time.RFC3339Nano), Keys: []instructionSigningTrustKey{trustedKey},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.verifyNewDeliveryExpiry(manifestBytes, signatureBytes,
		manifest.JobID, manifest.ClaimID, time.Now().UTC()); err == nil {
		t.Fatal("accepted a manifest whose absolute expiry has passed")
	}
}

func TestPendingAcceptedDeliveryCanBeReverifiedAfterExpiry(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	manifest := signing.InstructionExpiryManifest{
		Version: 1, DeviceID: "device_expiry_123", JobID: "job-expiry-3",
		ClaimID: "claim-expiry-3", ExpiresAt: time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
	}
	manifestBytes, err := signing.CanonicalInstructionExpiry(manifest)
	if err != nil {
		t.Fatal(err)
	}
	detached, err := signInstructionExpiryForAgentTest(key, "server-key-a", manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	signatureBytes, err := json.Marshal(detached)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := key.PublicKey().Bytes()
	pending := &PendingJob{
		ID: manifest.JobID, ClaimID: manifest.ClaimID, Phase: "accepted",
		AcceptanceID: "acceptance-confirmed-before-expiry",
		DeliveryExpiryManifest: manifestBytes, DeliveryExpirySignature: signatureBytes,
		DeliverySignerKeyID: "server-key-a", DeliverySignerPublicKey: publicKey,
		DeliverySignerFingerprint: fingerprintMLDSAPublicKey(publicKey),
		DeliverySignerStatus: "retiring",
	}
	client := &Client{cfg: Config{DeviceID: manifest.DeviceID}}
	if err := client.verifyPendingDeliveryExpiry(pending, false); err != nil {
		t.Fatalf("previously accepted delivery could not be re-verified after expiry: %v", err)
	}
	if err := client.verifyPendingDeliveryExpiry(pending, true); err == nil {
		t.Fatal("accepted delivery incorrectly passed the pre-acceptance expiry check")
	}
}

func encodeMLDSAPublicKey(t *testing.T, publicKey []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(publicKey)
}

func fingerprintMLDSAPublicKey(publicKey []byte) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:])
}

func TestVerifyNewDeliveryExpiryRequiresDeviceMTLSAndRejectsWrongClaim(t *testing.T) {
	dir := makeSecureIdentityTestDir(t)
	journal, err := openAgentStateJournal(filepath.Join(dir, "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	trustedKey := instructionSigningTrustKeyForTest(t, "server-key-a", "active")
	trustedKey.PublicKeyBase64 = encodeMLDSAPublicKey(t, key.PublicKey().Bytes())
	trustedKey.FingerprintSHA256 = fingerprintMLDSAPublicKey(key.PublicKey().Bytes())
	deviceID := "device_expiry_123"
	if err := journal.PutJSON(instructionSignerTrustJournalKey, instructionSigningTrustSnapshot{
		ProtocolVersion: 1, DeviceID: deviceID,
		RetrievedAt: time.Now().UTC().Format(time.RFC3339Nano), Keys: []instructionSigningTrustKey{trustedKey},
	}); err != nil {
		t.Fatal(err)
	}
	manifest := signing.InstructionExpiryManifest{
		Version: 1, DeviceID: deviceID, JobID: "job-expiry-4", ClaimID: "claim-expiry-4",
		ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	manifestBytes, err := signing.CanonicalInstructionExpiry(manifest)
	if err != nil {
		t.Fatal(err)
	}
	detached, err := signInstructionExpiryForAgentTest(key, "server-key-a", manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	signatureBytes, err := json.Marshal(detached)
	if err != nil {
		t.Fatal(err)
	}
	withoutMTLS := &Client{cfg: Config{DeviceID: deviceID}, journal: journal}
	if _, err := withoutMTLS.verifyNewDeliveryExpiry(manifestBytes, signatureBytes,
		manifest.JobID, manifest.ClaimID, time.Now().UTC()); err == nil {
		t.Fatal("accepted signed delivery without the dedicated mTLS transport and Server CA")
	}

	client := &Client{cfg: Config{
		DeviceID: deviceID, AgentAPIURL: "https://agent-api.example:8443",
		ServerCAFile: filepath.Join(dir, "server-ca.pem"),
	}, journal: journal}
	if _, err := client.verifyNewDeliveryExpiry(manifestBytes, signatureBytes,
		manifest.JobID, "different-claim", time.Now().UTC()); err == nil {
		t.Fatal("accepted signed manifest with a claim ID different from the actual claim")
	}

	tamperedSignature := append([]byte(nil), signatureBytes...)
	tamperedSignature[len(tamperedSignature)-4] ^= 1
	if _, err := client.verifyNewDeliveryExpiry(manifestBytes, tamperedSignature,
		manifest.JobID, manifest.ClaimID, time.Now().UTC()); err == nil {
		t.Fatal("accepted a tampered signature envelope")
	}
}

func signInstructionExpiryForAgentTest(privateKey *mldsa.PrivateKey, keyID string, manifest []byte) (signing.DetachedSignature, error) {
	if privateKey == nil {
		return signing.DetachedSignature{}, errors.New("test signing key is nil")
	}
	signature, err := privateKey.Sign(nil, manifest, &mldsa.Options{
		Context: "euryphos/v1/instruction/" + keyID,
	})
	if err != nil {
		return signing.DetachedSignature{}, err
	}
	return signing.DetachedSignature{
		Version: signing.SignatureVersion,
		Algorithm: signing.Algorithm,
		KeyID: keyID,
		Purpose: signing.PurposeInstruction,
		Signature: base64.StdEncoding.EncodeToString(signature),
	}, nil
}

func TestPendingDeliveryExpiryUsesExactDeadlineBoundary(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	const deviceID = "device_expiry_boundary"
	const jobID = "job-expiry-boundary"
	const claimID = "claim-expiry-boundary"
	const keyID = "server-key-boundary"
	base := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	expiresAt := base.Add(30 * time.Second)
	manifest := signing.InstructionExpiryManifest{
		Version: 1, DeviceID: deviceID, JobID: jobID, ClaimID: claimID,
		ExpiresAt: expiresAt.Format(time.RFC3339Nano),
	}
	manifestBytes, err := signing.CanonicalInstructionExpiry(manifest)
	if err != nil {
		t.Fatal(err)
	}
	detached, err := signInstructionExpiryForAgentTest(key, keyID, manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	signatureBytes, err := json.Marshal(detached)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := key.PublicKey().Bytes()
	pending := &PendingJob{
		ID: jobID, ClaimID: claimID, Phase: "received",
		DeliveryExpiryManifest: manifestBytes,
		DeliveryExpirySignature: signatureBytes,
		DeliverySignerKeyID: keyID,
		DeliverySignerPublicKey: publicKey,
		DeliverySignerFingerprint: fingerprintMLDSAPublicKey(publicKey),
		DeliverySignerStatus: "active",
	}
	client := &Client{cfg: Config{DeviceID: deviceID}}

	if err := client.verifyPendingDeliveryExpiryAt(pending, true, expiresAt.Add(-time.Nanosecond)); err != nil {
		t.Fatalf("claim immediately before expiry was rejected: %v", err)
	}
	if err := client.verifyPendingDeliveryExpiryAt(pending, true, expiresAt); err == nil {
		t.Fatal("claim exactly at the expiry boundary was accepted")
	}
	if err := client.verifyPendingDeliveryExpiryAt(pending, true, expiresAt.Add(time.Nanosecond)); err == nil {
		t.Fatal("claim immediately after expiry was accepted")
	}

	// A claim whose durable acceptance was already committed may be re-verified
	// after expiry; only its signature and identity binding are rechecked.
	pending.Phase = "accepted"
	pending.AcceptanceID = "acceptance-before-expiry"
	if err := client.verifyPendingDeliveryExpiryAt(pending, false, expiresAt.Add(time.Hour)); err != nil {
		t.Fatalf("previously accepted claim was rejected after expiry: %v", err)
	}
}
