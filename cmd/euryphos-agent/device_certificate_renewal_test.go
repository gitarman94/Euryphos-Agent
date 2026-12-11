package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type endpointRenewalTestFixture struct {
	client                 *Client
	server                 *httptest.Server
	deviceID               string
	activeKey              []byte
	activeChain            []byte
	stagedKey              []byte
	response               endpointDeviceCertificateRenewalResponse
	status                 int
	errorCode              string
	requests               int
	stageRequests          int
	requestCSRs            []string
	authHeaders            []string
	clientCertFingerprints []string
	activationCalls        int
	activationNATSRequests int
	finalizeCalls          int
	rollbackCalls          int
}

func newEndpointRenewalTestFixture(t *testing.T, activeExpired bool) *endpointRenewalTestFixture {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("protected file-backed endpoint renewal is Linux-only")
	}
	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "agent.json")
	deviceID := "22222222-2222-4222-8222-222222222222"
	cfg := Config{
		ServerURL: "https://unused-server.invalid",
		DeviceID: deviceID,
		DeviceToken: "device-token",
		AgentAPIURL: "https://unused-agent-api.invalid",
	}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	activeKey, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	activeMutation := func(cert *x509.Certificate) {
		if activeExpired {
			cert.NotBefore = now.Add(-48 * time.Hour)
			cert.NotAfter = now.Add(-time.Hour)
		} else {
			cert.NotAfter = now.Add(12 * time.Hour)
		}
	}
	activeChain := endpointCertificateTestChain(t, deviceID, activeKey, now, activeMutation)
	if err := writeProtectedIdentityFileExclusive(cfg.DeviceCertificateFile, activeChain, maxEndpointDeviceCertificateBytes); err != nil {
		t.Fatal(err)
	}
	stagedKey, stagedCSR, err := generateEndpointDeviceCSR(deviceID)
	if err != nil {
		t.Fatal(err)
	}
	keyPath, csrPath, _, _, err := endpointDeviceCertificateRenewalPaths(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeProtectedIdentityFileExclusive(keyPath, stagedKey, maxDevicePrivateKeyBytes); err != nil {
		t.Fatal(err)
	}
	if err := writeProtectedIdentityFileExclusive(csrPath, stagedCSR, maxDeviceCSRBytes); err != nil {
		t.Fatal(err)
	}
	stagedChain := endpointCertificateTestChain(t, deviceID, stagedKey, now, func(cert *x509.Certificate) {
		cert.NotAfter = now.Add(23 * time.Hour)
	})
	activeLeaf, err := parseEndpointDeviceCertificateLeaf(activeChain)
	if err != nil {
		t.Fatal(err)
	}
	stagedLeaf, err := parseEndpointDeviceCertificateLeaf(stagedChain)
	if err != nil {
		t.Fatal(err)
	}
	activeDigest := sha256.Sum256(activeLeaf.Raw)
	stagedDigest := sha256.Sum256(stagedLeaf.Raw)
	fixture := &endpointRenewalTestFixture{
		deviceID: deviceID,
		activeKey: activeKey,
		activeChain: activeChain,
		stagedKey: stagedKey,
		response: endpointDeviceCertificateRenewalResponse{
			Status: "staged",
			DeviceID: deviceID,
			RotationID: "550e8400-e29b-41d4-a716-446655440000",
			CertificateChainPEM: string(stagedChain),
			FingerprintSHA256: hex.EncodeToString(stagedDigest[:]),
			SerialNumber: stagedLeaf.SerialNumber.Text(16),
			PreviousFingerprintSHA256: hex.EncodeToString(activeDigest[:]),
			IssuedAt: stagedLeaf.NotBefore.Format(time.RFC3339Nano),
			ExpiresAt: stagedLeaf.NotAfter.Format(time.RFC3339Nano),
		},
		status: http.StatusCreated,
	}
	fixture.server = httptest.NewUnstartedServer(http.HandlerFunc(fixture.serveHTTP))
	fixture.server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	fixture.server.StartTLS()
	cfg.AgentAPIURL = fixture.server.URL
	baseClient := fixture.server.Client()
	baseTransport, ok := baseClient.Transport.(*http.Transport)
	if !ok || baseTransport.TLSClientConfig == nil {
		t.Fatal("test server did not provide a TLS HTTP transport")
	}
	mtlsTransport := baseTransport.Clone()
	mtlsTransport.TLSClientConfig = baseTransport.TLSClientConfig.Clone()
	activeClientCertificate, err := tls.X509KeyPair(activeChain, activeKey)
	if err != nil {
		t.Fatalf("load active device mTLS identity: %v", err)
	}
	mtlsTransport.TLSClientConfig.Certificates = []tls.Certificate{activeClientCertificate}
	fixture.client = &Client{
		cfg: cfg,
		agentHTTP: &http.Client{Transport: mtlsTransport, Timeout: 10 * time.Second},
		serverCRLRefreshOverride: func(context.Context) error { return nil },
		configPath: configPath,
	}
	fixture.client.deviceCertificateRenewalNATSOverride = func(_ context.Context, _ *Client, csrPEM []byte) (endpointDeviceCertificateRenewalResponse, error) {
		fixture.stageRequests++
		fixture.requestCSRs = append(fixture.requestCSRs, string(csrPEM))
		if err := validateEndpointDeviceCSR(fixture.deviceID, fixture.stagedKey, csrPEM); err != nil {
			return endpointDeviceCertificateRenewalResponse{}, err
		}
		if fixture.errorCode != "" {
			return endpointDeviceCertificateRenewalResponse{}, &agentNATSDeviceCertificateRenewalStageError{
				StatusCode: fixture.status,
				Code: fixture.errorCode,
			}
		}
		response := fixture.response
		response.Idempotent = fixture.stageRequests > 1
		return response, nil
	}
	fixture.client.deviceCertificateActivationNATSOverride = func(
		_ context.Context, _ *Client, request agentNATSDeviceCertificateActivationRequest,
	) (endpointDeviceCertificateRotationAPIResponse, error) {
		fixture.activationNATSRequests++
		if request.DeviceID != fixture.deviceID || request.RotationID != fixture.response.RotationID {
			return endpointDeviceCertificateRotationAPIResponse{}, errors.New("activation NATS request identity mismatch")
		}
		privateKey, err := parseEndpointPrivateKey(fixture.stagedKey)
		if err != nil {
			return endpointDeviceCertificateRotationAPIResponse{}, err
		}
		signature, err := base64.StdEncoding.DecodeString(request.ProofSignature)
		if err != nil {
			return endpointDeviceCertificateRotationAPIResponse{}, err
		}
		digest := sha256.Sum256(agentNATSDeviceCertificateActivationProofMessage(request))
		if !ecdsa.VerifyASN1(&privateKey.PublicKey, digest[:], signature) {
			return endpointDeviceCertificateRotationAPIResponse{}, errors.New("activation proof was not signed by the staged private key")
		}
		return endpointDeviceCertificateRotationAPIResponse{
			Status: "activated",
			DeviceID: fixture.deviceID,
			RotationID: fixture.response.RotationID,
			FingerprintSHA256: fixture.response.FingerprintSHA256,
			RollbackDeadline: time.Now().UTC().Add(30*time.Minute).Format(time.RFC3339Nano),
		}, nil
	}
	fixture.client.deviceCertificateRotationHTTPClient = func(rotationConfig Config) (*http.Client, error) {
		keyPEM, err := os.ReadFile(rotationConfig.DevicePrivateKeyFile)
		if err != nil { return nil, err }
		chainPEM, err := os.ReadFile(rotationConfig.DeviceCertificateFile)
		if err != nil { return nil, err }
		pair, err := tls.X509KeyPair(chainPEM, keyPEM)
		if err != nil { return nil, err }
		base := fixture.server.Client()
		baseTransport, ok := base.Transport.(*http.Transport)
		if !ok || baseTransport.TLSClientConfig == nil {
			return nil, errors.New("test TLS transport is unavailable")
		}
		transport := baseTransport.Clone()
		transport.TLSClientConfig = baseTransport.TLSClientConfig.Clone()
		transport.TLSClientConfig.Certificates = []tls.Certificate{pair}
		transport.TLSClientConfig.GetClientCertificate = nil
		return &http.Client{Transport: transport, Timeout: 10 * time.Second}, nil
	}
	t.Cleanup(fixture.server.Close)
	return fixture
}

func (f *endpointRenewalTestFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests++
	prefix := "/api/v1/devices/" + f.deviceID + "/identity/certificate/"
	if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, prefix) {
		http.Error(w, "unexpected request", http.StatusNotFound)
		return
	}
	f.authHeaders = append(f.authHeaders, r.Header.Get("Authorization"))
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "device mTLS certificate required", http.StatusUnauthorized)
		return
	}
	presented := endpointCertificateFingerprint(r.TLS.PeerCertificates[0])
	f.clientCertFingerprints = append(f.clientCertFingerprints, presented)
	var body struct {
		RotationID string `json:"rotation_id"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RotationID != f.response.RotationID {
		http.Error(w, "invalid rotation request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch strings.TrimPrefix(r.URL.Path, prefix) {
	case "activation":
		f.activationCalls++
		if !strings.EqualFold(presented, f.response.FingerprintSHA256) {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error":"replacement_certificate_proof_of_possession_required"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":"activated","device_id":f.deviceID,"rotation_id":body.RotationID,
			"fingerprint_sha256":f.response.FingerprintSHA256,
			"rollback_deadline":time.Now().UTC().Add(30*time.Minute).Format(time.RFC3339Nano),
		})
	case "finalize":
		f.finalizeCalls++
		if !strings.EqualFold(presented, f.response.FingerprintSHA256) {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error":"replacement_certificate_required"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status":"finalized","device_id":f.deviceID,"rotation_id":body.RotationID})
	case "rollback":
		f.rollbackCalls++
		activeLeaf, err := parseEndpointDeviceCertificateLeaf(f.activeChain)
		if err != nil || !strings.EqualFold(presented, endpointCertificateFingerprint(activeLeaf)) {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error":"previous_certificate_proof_of_possession_required"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status":"rolled_back","device_id":f.deviceID,"rotation_id":body.RotationID})
	default:
		http.Error(w, "unexpected rotation endpoint", http.StatusNotFound)
	}
}

func assertEndpointRenewalNATS(t *testing.T, fixture *endpointRenewalTestFixture) {
	t.Helper()
	if fixture.stageRequests == 0 {
		t.Fatal("renewal stage was not sent over the NATS request path")
	}
	if len(fixture.authHeaders) != 0 || len(fixture.clientCertFingerprints) != 0 {
		t.Fatalf("renewal stage unexpectedly used HTTPS/mTLS: authorization=%#v client certificates=%#v",
			fixture.authHeaders, fixture.clientCertFingerprints)
	}
}

func TestStageEndpointDeviceCertificateRenewalUsesNATSWithoutHTTPSAndServerEligibility(t *testing.T) {
	fixture := newEndpointRenewalTestFixture(t, false)
	fixture.client.cfg.AgentAPIURL = ""
	fixture.status = http.StatusConflict
	fixture.errorCode = "device_certificate_renewal_not_due"
	if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err != nil {
		t.Fatalf("not-due response must be a Server-policy no-op: %v", err)
	}
	if fixture.stageRequests != 1 || len(fixture.requestCSRs) != 1 || fixture.requestCSRs[0] == "" {
		t.Fatalf("expected one NATS renewal-stage request with a CSR: stage requests=%d", fixture.stageRequests)
	}
	assertEndpointRenewalNATS(t, fixture)
	_, _, chainPath, metadataPath, err := endpointDeviceCertificateRenewalPaths(fixture.client.configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{chainPath, metadataPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("not-due response unexpectedly persisted %s: %v", path, err)
		}
	}
}

func TestStageEndpointDeviceCertificateRenewalPersistsAndRecoversIdempotently(t *testing.T) {
	fixture := newEndpointRenewalTestFixture(t, false)
	activeKeyBefore, _ := os.ReadFile(fixture.client.cfg.DevicePrivateKeyFile)
	activeChainBefore, _ := os.ReadFile(fixture.client.cfg.DeviceCertificateFile)
	if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err != nil {
		t.Fatalf("stage certificate renewal: %v", err)
	}
	assertEndpointRenewalNATS(t, fixture)
	keyPath, csrPath, chainPath, metadataPath, err := endpointDeviceCertificateRenewalPaths(fixture.client.configPath)
	if err != nil {
		t.Fatal(err)
	}
	key, keyExists, err := inspectProtectedIdentityFile(keyPath, maxDevicePrivateKeyBytes)
	if err != nil || !keyExists {
		t.Fatalf("staged private key unavailable: exists=%v err=%v", keyExists, err)
	}
	csr, csrExists, err := inspectProtectedIdentityFile(csrPath, maxDeviceCSRBytes)
	if err != nil || !csrExists {
		t.Fatalf("staged CSR unavailable: exists=%v err=%v", csrExists, err)
	}
	if err := validateEndpointDeviceCSR(fixture.deviceID, key, csr); err != nil {
		t.Fatalf("staged key/CSR pair invalid: %v", err)
	}
	chain, chainExists, err := inspectProtectedIdentityFile(chainPath, maxEndpointDeviceCertificateBytes)
	if err != nil || !chainExists {
		t.Fatalf("staged certificate chain unavailable: exists=%v err=%v", chainExists, err)
	}
	metadataBytes, metadataExists, err := inspectProtectedIdentityFile(metadataPath, maxEndpointDeviceRenewalMetadataBytes)
	if err != nil || !metadataExists {
		t.Fatalf("staged rotation metadata unavailable: exists=%v err=%v", metadataExists, err)
	}
	var metadata endpointDeviceCertificateRenewalMetadata
	if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.RotationID != fixture.response.RotationID || metadata.CSRHash == "" {
		t.Fatalf("incorrect staged rotation metadata: %+v", metadata)
	}
	if err := validateEndpointDeviceCertificate(fixture.deviceID, key, chain, time.Now().UTC()); err != nil {
		t.Fatalf("staged certificate validation failed: %v", err)
	}
	for _, path := range []string{keyPath, csrPath, chainPath, metadataPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("staged file %s is not mode 0600: info=%v err=%v", path, info, err)
		}
	}
	if err := os.Remove(metadataPath); err != nil {
		t.Fatal(err)
	}
	if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err != nil {
		t.Fatalf("recover partial staged renewal: %v", err)
	}
	if fixture.stageRequests != 2 || len(fixture.requestCSRs) != 2 || fixture.requestCSRs[0] != fixture.requestCSRs[1] {
		t.Fatalf("retry did not reuse the identical staged CSR over NATS: stage requests=%d", fixture.stageRequests)
	}
	chainAfter, _ := os.ReadFile(chainPath)
	if !bytes.Equal(chain, chainAfter) {
		t.Fatal("retry replaced the staged certificate chain")
	}
	activeKeyAfter, _ := os.ReadFile(fixture.client.cfg.DevicePrivateKeyFile)
	activeChainAfter, _ := os.ReadFile(fixture.client.cfg.DeviceCertificateFile)
	if !bytes.Equal(activeKeyBefore, activeKeyAfter) || !bytes.Equal(activeChainBefore, activeChainAfter) {
		t.Fatal("staging modified the active certificate or private key")
	}
}

func TestStageEndpointDeviceCertificateRenewalReconstructsCSRFromInterruptedKeyWrite(t *testing.T) {
	fixture := newEndpointRenewalTestFixture(t, false)
	_, csrPath, _, _, err := endpointDeviceCertificateRenewalPaths(fixture.client.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(csrPath); err != nil {
		t.Fatal(err)
	}
	if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err != nil {
		t.Fatalf("reconstruct CSR from persisted staged key: %v", err)
	}
	csr, exists, err := inspectProtectedIdentityFile(csrPath, maxDeviceCSRBytes)
	if err != nil || !exists {
		t.Fatalf("reconstructed staged CSR unavailable: exists=%v err=%v", exists, err)
	}
	if err := validateEndpointDeviceCSR(fixture.deviceID, fixture.stagedKey, csr); err != nil {
		t.Fatalf("reconstructed CSR does not match staged key: %v", err)
	}
}

func TestStageEndpointDeviceCertificateRenewalRejectsMismatchedServerMetadata(t *testing.T) {
	tests := []struct {
		name string
		mutate func(*endpointDeviceCertificateRenewalResponse)
	}{
		{"wrong device ID", func(r *endpointDeviceCertificateRenewalResponse) { r.DeviceID = "another-device" }},
		{"invalid rotation ID", func(r *endpointDeviceCertificateRenewalResponse) { r.RotationID = "not-a-uuid" }},
		{"wrong fingerprint", func(r *endpointDeviceCertificateRenewalResponse) { r.FingerprintSHA256 = strings.Repeat("0",64) }},
		{"wrong serial", func(r *endpointDeviceCertificateRenewalResponse) { r.SerialNumber = "ff" }},
		{"wrong prior fingerprint", func(r *endpointDeviceCertificateRenewalResponse) { r.PreviousFingerprintSHA256 = strings.Repeat("a",64) }},
		{"wrong issued timestamp", func(r *endpointDeviceCertificateRenewalResponse) { r.IssuedAt = time.Now().Add(-time.Hour).Format(time.RFC3339Nano) }},
		{"wrong expiry timestamp", func(r *endpointDeviceCertificateRenewalResponse) { r.ExpiresAt = time.Now().Add(48*time.Hour).Format(time.RFC3339Nano) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newEndpointRenewalTestFixture(t, false)
			test.mutate(&fixture.response)
			if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err == nil {
				t.Fatal("mismatched staged renewal metadata was accepted")
			}
			_, _, chainPath, metadataPath, err := endpointDeviceCertificateRenewalPaths(fixture.client.configPath)
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{chainPath, metadataPath} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("invalid renewal response persisted at %s: %v", path, err)
				}
			}
		})
	}
}

func TestStageEndpointDeviceCertificateRenewalRefusesExpiredActiveIdentity(t *testing.T) {
	fixture := newEndpointRenewalTestFixture(t, true)
	if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err == nil {
		t.Fatal("expired active certificate must not start authenticated renewal")
	}
	if fixture.stageRequests != 0 {
		t.Fatalf("expired active certificate made %d NATS renewal-stage requests; want zero", fixture.stageRequests)
	}
}

func TestStageEndpointDeviceCertificateRenewalSurfacesExpiredServerDecision(t *testing.T) {
	fixture := newEndpointRenewalTestFixture(t, false)
	fixture.status = http.StatusConflict
	fixture.errorCode = "current_device_certificate_expired"
	if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "current_device_certificate_expired") {
		t.Fatalf("expired-certificate Server decision was not surfaced: %v", err)
	}
}
