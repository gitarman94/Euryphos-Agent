package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type endpointRenewalTestFixture struct {
	client                 *Client
	deviceID               string
	activeKey              []byte
	activeChain            []byte
	stagedKey              []byte
	response               endpointDeviceCertificateRenewalResponse
	status                 int
	errorCode              string
	stageRequests          int
	requestCSRs            []string
	activationCalls        int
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
	deviceID := "device_renew_123"
	cfg := Config{
		ServerURL: "https://unused-server.invalid",
		DeviceID: deviceID,
		DeviceToken: "device-token",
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
	fixture.client = &Client{
		cfg: cfg,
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
	fixture.client.deviceCertificateRotationNATSOverride = func(
		_ context.Context, _ *Client, operation, rotationID, reason string, proofKey []byte,
	) (endpointDeviceCertificateRotationAPIResponse, error) {
		if rotationID != fixture.response.RotationID {
			return endpointDeviceCertificateRotationAPIResponse{}, errors.New("rotation ID does not match staged response")
		}
		var expectedKey, expectedChain []byte
		switch operation {
		case "activation":
			expectedKey, expectedChain = fixture.stagedKey, []byte(fixture.response.CertificateChainPEM)
		case "finalize":
			expectedKey, expectedChain = fixture.stagedKey, []byte(fixture.response.CertificateChainPEM)
		case "rollback":
			expectedKey, expectedChain = fixture.activeKey, fixture.activeChain
		default:
			return endpointDeviceCertificateRotationAPIResponse{}, errors.New("unexpected NATS certificate rotation operation")
		}
		if !bytes.Equal(proofKey, expectedKey) {
			return endpointDeviceCertificateRotationAPIResponse{}, errors.New("NATS certificate rotation used the wrong proof key")
		}
		if err := validateEndpointDeviceCertificate(fixture.deviceID, proofKey, expectedChain, time.Now().UTC()); err != nil {
			return endpointDeviceCertificateRotationAPIResponse{}, fmt.Errorf("validate NATS proof key: %w", err)
		}
		switch operation {
		case "activation":
			fixture.activationCalls++
			return endpointDeviceCertificateRotationAPIResponse{
				Status: "activated", DeviceID: fixture.deviceID, RotationID: rotationID,
				FingerprintSHA256: fixture.response.FingerprintSHA256,
				RollbackDeadline: time.Now().UTC().Add(30*time.Minute).Format(time.RFC3339Nano),
			}, nil
		case "rollback":
			fixture.rollbackCalls++
			return endpointDeviceCertificateRotationAPIResponse{
				Status: "rolled_back", DeviceID: fixture.deviceID, RotationID: rotationID,
			}, nil
		default:
			fixture.finalizeCalls++
			return endpointDeviceCertificateRotationAPIResponse{
				Status: "finalized", DeviceID: fixture.deviceID, RotationID: rotationID,
			}, nil
		}
	}
	return fixture
}

func assertEndpointRenewalNATS(t *testing.T, fixture *endpointRenewalTestFixture) {
	t.Helper()
	if fixture.stageRequests == 0 {
		t.Fatal("renewal stage was not sent over the NATS request path")
	}
	if fixture.client.cfg.AgentAPIURL != "" || fixture.client.agentHTTP != nil {
		t.Fatal("certificate renewal fixture unexpectedly configured an Agent HTTPS transport")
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
