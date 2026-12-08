package main

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/signing"
)

func TestValidateInstructionSigningTrustResponse(t *testing.T) {
	validA := instructionSigningTrustKeyForTest(t, "server-key-a", "active")
	validB := instructionSigningTrustKeyForTest(t, "server-key-b", "retiring")
	valid := instructionSigningTrustResponse{ProtocolVersion: 1, DeviceID: "device_signer_123", Keys: []instructionSigningTrustKey{validA, validB}}
	if err := validateInstructionSigningTrustResponse(valid, valid.DeviceID); err != nil {
		t.Fatalf("valid trust response rejected: %v", err)
	}

	tests := []struct {
		name string
		mutate func(*instructionSigningTrustResponse)
	}{
		{"wrong protocol", func(v *instructionSigningTrustResponse) { v.ProtocolVersion = 2 }},
		{"wrong device", func(v *instructionSigningTrustResponse) { v.DeviceID = "device_other_123" }},
		{"duplicate key ID", func(v *instructionSigningTrustResponse) { v.Keys = []instructionSigningTrustKey{validA, validA} }},
		{"multiple active keys", func(v *instructionSigningTrustResponse) { duplicate := validB; duplicate.Status = "active"; v.Keys = []instructionSigningTrustKey{validA, duplicate} }},
		{"unsupported status", func(v *instructionSigningTrustResponse) { bad := validA; bad.Status = "pending"; v.Keys = []instructionSigningTrustKey{bad} }},
		{"bad fingerprint", func(v *instructionSigningTrustResponse) { bad := validA; bad.FingerprintSHA256 = strings.Repeat("0", 64); v.Keys = []instructionSigningTrustKey{bad} }},
		{"noncanonical base64", func(v *instructionSigningTrustResponse) { bad := validA; bad.PublicKeyBase64 += "\n"; v.Keys = []instructionSigningTrustKey{bad} }},
		{"wrong algorithm", func(v *instructionSigningTrustResponse) { bad := validA; bad.Algorithm = "ML-DSA-65"; v.Keys = []instructionSigningTrustKey{bad} }},
		{"path key ID", func(v *instructionSigningTrustResponse) { bad := validA; bad.KeyID = "../escape"; v.Keys = []instructionSigningTrustKey{bad} }},
		{"oversized key set", func(v *instructionSigningTrustResponse) { v.Keys = make([]instructionSigningTrustKey, instructionSignerTrustMaxKeys+1) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := valid
			value.Keys = append([]instructionSigningTrustKey(nil), valid.Keys...)
			test.mutate(&value)
			if err := validateInstructionSigningTrustResponse(value, valid.DeviceID); err == nil {
				t.Fatal("invalid trust response was accepted")
			}
		})
	}
}

func TestReconcileInstructionSigningTrustPreservesRetirementTombstones(t *testing.T) {
	keyA := instructionSigningTrustKeyForTest(t, "server-key-a", "active")
	keyB := instructionSigningTrustKeyForTest(t, "server-key-b", "retiring")
	previous := instructionSigningTrustSnapshot{
		ProtocolVersion: 1, DeviceID: "device_signer_123",
		RetrievedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Keys: []instructionSigningTrustKey{keyA, keyB},
	}
	next := instructionSigningTrustSnapshot{
		ProtocolVersion: 1, DeviceID: previous.DeviceID,
		RetrievedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Keys: []instructionSigningTrustKey{keyB},
	}
	tombstones, err := reconcileInstructionSigningTrust(previous, next)
	if err != nil {
		t.Fatal(err)
	}
	if len(tombstones) != 1 || tombstones[0].KeyID != keyA.KeyID ||
		tombstones[0].FingerprintSHA256 != keyA.FingerprintSHA256 {
		t.Fatalf("retired signer was not preserved as a tombstone: %+v", tombstones)
	}

	reintroduced := next
	reintroduced.Keys = []instructionSigningTrustKey{keyA}
	reintroduced.Tombstones = tombstones
	if _, err := reconcileInstructionSigningTrust(reintroduced, reintroduced); err == nil {
		t.Fatal("retired signer key was silently reintroduced")
	}
	alias := instructionSigningTrustKeyForTest(t, "different-key-id", "active")
	alias.PublicKeyBase64 = keyA.PublicKeyBase64
	alias.FingerprintSHA256 = keyA.FingerprintSHA256
	aliasNext := next
	aliasNext.Keys = []instructionSigningTrustKey{alias}
	if _, err := reconcileInstructionSigningTrust(previous, aliasNext); err == nil {
		t.Fatal("existing signer fingerprint was accepted under an alias ID")
	}
	changed := keyA
	changed.PublicKeyBase64 = keyB.PublicKeyBase64
	changed.FingerprintSHA256 = keyB.FingerprintSHA256
	changedNext := next
	changedNext.Keys = []instructionSigningTrustKey{changed}
	if _, err := reconcileInstructionSigningTrust(previous, changedNext); err == nil {
		t.Fatal("public key changed under an existing key ID")
	}
}

func TestRefreshInstructionSigningTrustUsesMTLSAndEncryptedJournal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed endpoint mTLS identity is Linux-only")
	}
	const deviceID = "device_signer_sync_123"
	baseDir := makeSecureIdentityTestDir(t)
	configPath := filepath.Join(baseDir, "agent.json")
	cfg := Config{
		ServerURL: "https://legacy.euryphos.test",
		DeviceID: deviceID,
		DeviceToken: "legacy-token-must-not-be-sent",
	}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	privateKeyPEM, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	chain := endpointCertificateTestChain(t, deviceID, privateKeyPEM, time.Now().UTC(), nil)
	if err := writeProtectedIdentityFileExclusive(cfg.DeviceCertificateFile, chain, maxEndpointDeviceCertificateBytes); err != nil {
		t.Fatal(err)
	}

	keyA := instructionSigningTrustKeyForTest(t, "server-key-a", "active")
	keyB := instructionSigningTrustKeyForTest(t, "server-key-b", "retiring")
	current := instructionSigningTrustResponse{ProtocolVersion: 1, DeviceID: deviceID, Keys: []instructionSigningTrustKey{keyA, keyB}}
	var responseMu sync.Mutex
	var requestCount int
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		responseMu.Lock()
		defer responseMu.Unlock()
		requestCount++
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/devices/"+deviceID+"/instruction-signing-keys" {
			t.Errorf("unexpected signer trust request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("instruction signer trust request must not send bearer credentials")
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			t.Error("instruction signer trust request did not present its endpoint certificate")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(current)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()

	cfg.AgentAPIURL = server.URL
	cfg.ServerCAFile = filepath.Join(baseDir, "independently-provisioned-server-ca.pem")
	if server.TLS == nil || len(server.TLS.Certificates) == 0 || len(server.TLS.Certificates[0].Certificate) == 0 {
		t.Fatal("test TLS server certificate is unavailable")
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.TLS.Certificates[0].Certificate[0]})
	if err := os.WriteFile(cfg.ServerCAFile, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	agentHTTP, err := newDeviceMTLSHTTPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	client := &Client{cfg: cfg, http: server.Client(), agentHTTP: agentHTTP, journal: journal, configPath: configPath,
		serverCRLRefreshOverride: func(context.Context) error { return nil }}

	if err := client.refreshInstructionSigningTrust(context.Background()); err != nil {
		t.Fatalf("initial mTLS trust refresh failed: %v", err)
	}
	var first instructionSigningTrustSnapshot
	found, err := journal.GetJSON(instructionSignerTrustJournalKey, &first)
	if err != nil || !found {
		t.Fatalf("read encrypted trust snapshot found=%t error=%v", found, err)
	}
	if len(first.Keys) != 2 || len(first.Tombstones) != 0 || first.DeviceID != deviceID {
		t.Fatalf("unexpected persisted trust snapshot: %+v", first)
	}
	if _, err := time.Parse(time.RFC3339Nano, first.RetrievedAt); err != nil {
		t.Fatalf("trust snapshot did not record its retrieval time: %v", err)
	}

	responseMu.Lock()
	current = instructionSigningTrustResponse{ProtocolVersion: 1, DeviceID: deviceID, Keys: []instructionSigningTrustKey{keyB}}
	responseMu.Unlock()
	if err := client.refreshInstructionSigningTrust(context.Background()); err != nil {
		t.Fatalf("retirement trust refresh failed: %v", err)
	}
	var second instructionSigningTrustSnapshot
	if found, err := journal.GetJSON(instructionSignerTrustJournalKey, &second); err != nil || !found {
		t.Fatalf("read rotated trust snapshot found=%t error=%v", found, err)
	}
	if len(second.Keys) != 1 || second.Keys[0].KeyID != keyB.KeyID || len(second.Tombstones) != 1 ||
		second.Tombstones[0].KeyID != keyA.KeyID {
		t.Fatalf("retired key trust was not removed and tombstoned: %+v", second)
	}

	responseMu.Lock()
	current = instructionSigningTrustResponse{ProtocolVersion: 1, DeviceID: deviceID, Keys: []instructionSigningTrustKey{keyA}}
	responseMu.Unlock()
	if err := client.refreshInstructionSigningTrust(context.Background()); err == nil {
		t.Fatal("revoked/removed signer was silently reintroduced by the Server")
	}
	var afterFailure instructionSigningTrustSnapshot
	if found, err := journal.GetJSON(instructionSignerTrustJournalKey, &afterFailure); err != nil || !found {
		t.Fatalf("read trust after rejected refresh found=%t error=%v", found, err)
	}
	if len(afterFailure.Keys) != 1 || afterFailure.Keys[0].KeyID != keyB.KeyID ||
		len(afterFailure.Tombstones) != 1 || afterFailure.Tombstones[0].KeyID != keyA.KeyID {
		t.Fatalf("rejected response overwrote last good trust state: %+v", afterFailure)
	}
	responseMu.Lock()
	gotRequests := requestCount
	responseMu.Unlock()
	if gotRequests != 3 {
		t.Fatalf("trust endpoint received %d requests, want 3", gotRequests)
	}
}

func instructionSigningTrustKeyForTest(t *testing.T, keyID, status string) instructionSigningTrustKey {
	t.Helper()
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	publicKey := privateKey.PublicKey().Bytes()
	fingerprint := sha256.Sum256(publicKey)
	return instructionSigningTrustKey{
		KeyID: keyID, Algorithm: "ML-DSA-87",
		PublicKeyBase64: base64.StdEncoding.EncodeToString(publicKey),
		FingerprintSHA256: hex.EncodeToString(fingerprint[:]), Status: status,
	}
}

func TestInstructionSignerTrustRefreshRequiresIndependentServerCA(t *testing.T) {
	journal, err := openAgentStateJournal(filepath.Join(makeSecureIdentityTestDir(t), "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	client := &Client{cfg: Config{AgentAPIURL: "https://agent-api.example:8443", DeviceID: "device_123"}, http: http.DefaultClient, journal: journal}
	if err := client.refreshInstructionSigningTrust(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "server_ca_file is required") {
		t.Fatalf("mTLS signer trust refresh without independent Server CA returned %v", err)
	}
}



func TestRevokedInstructionSignerCannotBeReintroducedAfterAgentRestart(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed endpoint mTLS identity is Linux-only")
	}

	const deviceID = "device_signer_revoke_123"
	baseDir := makeSecureIdentityTestDir(t)
	configPath := filepath.Join(baseDir, "agent.json")
	cfg := Config{
		ServerURL: "https://legacy.euryphos.test",
		DeviceID: deviceID,
		DeviceToken: "legacy-token-must-not-be-sent",
	}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	privateKeyPEM, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	chain := endpointCertificateTestChain(t, deviceID, privateKeyPEM, time.Now().UTC(), nil)
	if err := writeProtectedIdentityFileExclusive(cfg.DeviceCertificateFile, chain, maxEndpointDeviceCertificateBytes); err != nil {
		t.Fatal(err)
	}

	activePrivate, activeKey := instructionSignerTrustKeyPairForTest(t, "server-key-active", "active")
	revokedPrivate, revokedKey := instructionSignerTrustKeyPairForTest(t, "server-key-revoked", "retiring")
	current := instructionSigningTrustResponse{
		ProtocolVersion: 1,
		DeviceID: deviceID,
		Keys: []instructionSigningTrustKey{activeKey, revokedKey},
	}
	var responseMu sync.Mutex
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		responseMu.Lock()
		defer responseMu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/devices/"+deviceID+"/instruction-signing-keys" {
			t.Errorf("unexpected signer trust request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("instruction signer trust request must not send bearer credentials")
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			t.Error("instruction signer trust request did not present its endpoint certificate")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(current)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert,
	}
	server.StartTLS()
	defer server.Close()

	cfg.AgentAPIURL = server.URL
	cfg.ServerCAFile = filepath.Join(baseDir, "independently-provisioned-server-ca.pem")
	if server.TLS == nil || len(server.TLS.Certificates) == 0 || len(server.TLS.Certificates[0].Certificate) == 0 {
		t.Fatal("test TLS server certificate is unavailable")
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.TLS.Certificates[0].Certificate[0]})
	if err := os.WriteFile(cfg.ServerCAFile, caPEM, 0600); err != nil {
		t.Fatal(err)
	}

	openClient := func() (*Client, func()) {
		t.Helper()
		agentHTTP, err := newDeviceMTLSHTTPClient(cfg)
		if err != nil {
			t.Fatalf("create device mTLS client: %v", err)
		}
		journal, err := openAgentStateJournal(configPath)
		if err != nil {
			t.Fatalf("open encrypted Agent state journal: %v", err)
		}
		return &Client{cfg: cfg, http: server.Client(), agentHTTP: agentHTTP, journal: journal, configPath: configPath,
			serverCRLRefreshOverride: func(context.Context) error { return nil }}, func() { _ = journal.Close() }
	}

	client, closeJournal := openClient()
	if err := client.refreshInstructionSigningTrust(context.Background()); err != nil {
		t.Fatalf("initial signer trust refresh failed: %v", err)
	}

	now := time.Now().UTC()
	revokedManifest := signing.InstructionExpiryManifest{
		Version: 1,
		DeviceID: deviceID,
		JobID: "job-signed-by-revoked-key",
		ClaimID: "claim-signed-by-revoked-key",
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano),
	}
	revokedManifestBytes, err := signing.CanonicalInstructionExpiry(revokedManifest)
	if err != nil {
		t.Fatal(err)
	}
	revokedSignature, err := signInstructionExpiryForAgentTest(revokedPrivate, revokedKey.KeyID, revokedManifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	revokedSignatureBytes, err := json.Marshal(revokedSignature)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.verifyNewDeliveryExpiry(revokedManifestBytes, revokedSignatureBytes,
		revokedManifest.JobID, revokedManifest.ClaimID, now); err != nil {
		t.Fatalf("claim from the initially trusted retiring signer was rejected: %v", err)
	}

	// The Server has now revoked the retiring key and omits it from the mTLS
	// trust response. Refresh must persist a tombstone before another claim is
	// considered, so no new claim can use this signer.
	responseMu.Lock()
	current = instructionSigningTrustResponse{
		ProtocolVersion: 1,
		DeviceID: deviceID,
		Keys: []instructionSigningTrustKey{activeKey},
	}
	responseMu.Unlock()
	if err := client.refreshInstructionSigningTrust(context.Background()); err != nil {
		t.Fatalf("refresh after signer revocation failed: %v", err)
	}
	if _, err := client.verifyNewDeliveryExpiry(revokedManifestBytes, revokedSignatureBytes,
		revokedManifest.JobID, revokedManifest.ClaimID, time.Now().UTC()); err == nil {
		t.Fatal("Agent accepted a new claim signed by a key removed from the authenticated trust set")
	}

	activeManifest := revokedManifest
	activeManifest.JobID = "job-signed-by-active-key"
	activeManifest.ClaimID = "claim-signed-by-active-key"
	activeManifestBytes, err := signing.CanonicalInstructionExpiry(activeManifest)
	if err != nil {
		t.Fatal(err)
	}
	activeSignature, err := signInstructionExpiryForAgentTest(activePrivate, activeKey.KeyID, activeManifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	activeSignatureBytes, err := json.Marshal(activeSignature)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.verifyNewDeliveryExpiry(activeManifestBytes, activeSignatureBytes,
		activeManifest.JobID, activeManifest.ClaimID, time.Now().UTC()); err != nil {
		t.Fatalf("current active signer was rejected after retiring-key revocation: %v", err)
	}

	closeJournal()
	client, closeJournal = openClient()
	defer closeJournal()
	if err := client.refreshInstructionSigningTrust(context.Background()); err != nil {
		t.Fatalf("trust refresh after Agent restart failed: %v", err)
	}
	if _, err := client.verifyNewDeliveryExpiry(revokedManifestBytes, revokedSignatureBytes,
		revokedManifest.JobID, revokedManifest.ClaimID, time.Now().UTC()); err == nil {
		t.Fatal("Agent accepted a revoked signer after reopening its encrypted trust journal")
	}

	// A stale Server replica or replayed trust response must not resurrect a
	// key that the Agent has already tombstoned.
	responseMu.Lock()
	current = instructionSigningTrustResponse{
		ProtocolVersion: 1,
		DeviceID: deviceID,
		Keys: []instructionSigningTrustKey{activeKey, revokedKey},
	}
	responseMu.Unlock()
	if err := client.refreshInstructionSigningTrust(context.Background()); err == nil {
		t.Fatal("Agent accepted a stale trust response that reintroduced a revoked signer")
	}

	var final instructionSigningTrustSnapshot
	found, err := client.journal.GetJSON(instructionSignerTrustJournalKey, &final)
	if err != nil || !found {
		t.Fatalf("read final encrypted trust snapshot found=%t error=%v", found, err)
	}
	if len(final.Keys) != 1 || final.Keys[0].KeyID != activeKey.KeyID ||
		len(final.Tombstones) != 1 || final.Tombstones[0].KeyID != revokedKey.KeyID ||
		final.Tombstones[0].FingerprintSHA256 != revokedKey.FingerprintSHA256 {
		t.Fatalf("revoked signer state was not preserved across restart/replay: %+v", final)
	}
}

func instructionSignerTrustKeyPairForTest(t *testing.T, keyID, status string) (*mldsa.PrivateKey, instructionSigningTrustKey) {
	t.Helper()
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	publicKey := privateKey.PublicKey().Bytes()
	digest := sha256.Sum256(publicKey)
	return privateKey, instructionSigningTrustKey{
		KeyID: keyID,
		Algorithm: "ML-DSA-87",
		PublicKeyBase64: base64.StdEncoding.EncodeToString(publicKey),
		FingerprintSHA256: hex.EncodeToString(digest[:]),
		Status: status,
	}
}
