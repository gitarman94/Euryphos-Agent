package main

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const testNATSDeviceID = "2d5a4f80-8d9e-4dc1-9b22-41b20e9a34c2"

func TestDecodeNATSBootstrapCertificateResponse(t *testing.T) {
	authority := newAgentServerCRLTestAuthority(t)
	crlPEM := authority.makeCRL(t, 1, false)
	_, crlMetadata, err := inspectEndpointDeviceServerCRL(crlPEM, authority.issuer, time.Now().UTC(), false)
	if err != nil { t.Fatal(err) }
	valid := natsBootstrapCertificateResponse{
		ProtocolVersion: natsBootstrapProtocolVersion,
		ServerCRLProtocolVersion: 1,
		ServerCRLIssuerCertificatePEM: string(authority.issuerPEM),
		ServerCRLPEM: string(crlPEM),
		ServerCRLNumber: crlMetadata.Number.String(),
		ServerCRLThisUpdate: crlMetadata.ThisUpdate,
		ServerCRLNextUpdate: crlMetadata.NextUpdate,
		ServerCRLRevokedCount: crlMetadata.RevokedCount,
		Status: "issued",
		DeviceID: testNATSDeviceID,
		CertificateChain: "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n",
		FingerprintSHA256: strings.Repeat("A", 64),
		SerialNumber: "01",
		IssuedAt: "2026-12-07T12:00:00Z",
		ExpiresAt: "2027-12-07T12:00:00Z",
	}
	payload, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeNATSBootstrapCertificateResponse(payload, testNATSDeviceID)
	if err != nil {
		t.Fatalf("decode valid certificate response: %v", err)
	}
	if decoded.CertificateChain != valid.CertificateChain || decoded.DeviceID != testNATSDeviceID {
		t.Fatalf("decoded certificate response differs: %+v", decoded)
	}

	if _, err := decodeNATSBootstrapCertificateResponse(payload, "3d5a4f80-8d9e-4dc1-9b22-41b20e9a34c2"); err == nil {
		t.Fatal("response for a different device identity was accepted")
	}
	badExpiry := valid
	badExpiry.ExpiresAt = badExpiry.IssuedAt
	badPayload, err := json.Marshal(badExpiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeNATSBootstrapCertificateResponse(badPayload, testNATSDeviceID); err == nil {
		t.Fatal("certificate expiry not after issuance was accepted")
	}
	unknown := strings.TrimSuffix(string(payload), "}") + `,"unexpected":true}`
	if _, err := decodeNATSBootstrapCertificateResponse([]byte(unknown), testNATSDeviceID); err == nil {
		t.Fatal("unknown response field was accepted")
	}
	if _, err := decodeNATSBootstrapCertificateResponse(append(payload, []byte("{}")...), testNATSDeviceID); err == nil {
		t.Fatal("trailing JSON response was accepted")
	}
}

func TestNATSBootstrapCertificateRequestIsBoundToDeviceAndToken(t *testing.T) {
	csr := []byte("-----BEGIN CERTIFICATE REQUEST-----\nZmFrZQ==\n-----END CERTIFICATE REQUEST-----\n")
	token := strings.Repeat("a", 64)
	payload, err := marshalNATSBootstrapCertificateRequest(testNATSDeviceID, token, csr)
	if err != nil {
		t.Fatalf("marshal valid NATS certificate request: %v", err)
	}
	var request natsBootstrapCertificateRequest
	if err := json.Unmarshal(payload, &request); err != nil {
		t.Fatal(err)
	}
	if request.ProtocolVersion != natsBootstrapProtocolVersion || request.Operation != "certificate" ||
		request.DeviceID != testNATSDeviceID || request.DeviceToken != token || request.CSRPEM != string(csr) {
		t.Fatalf("marshaled NATS certificate request is not bound to the expected identity: %+v", request)
	}
	if _, err := marshalNATSBootstrapCertificateRequest(testNATSDeviceID, strings.Repeat("A", 64), csr); err == nil {
		t.Fatal("uppercase device token was accepted")
	}
	if _, err := marshalNATSBootstrapCertificateRequest(testNATSDeviceID, strings.Repeat("a", 63), csr); err == nil {
		t.Fatal("short device token was accepted")
	}
	if _, err := marshalNATSBootstrapCertificateRequest("not-a-device-id", token, csr); err == nil {
		t.Fatal("invalid device UUID was accepted")
	}
	if _, err := marshalNATSBootstrapCertificateRequest(testNATSDeviceID, token, nil); err == nil {
		t.Fatal("empty CSR was accepted")
	}
}

// TestResumeNATSBootstrapCertificateAcceptsSavedIdentityWithoutBootstrapCredential
// verifies that recovery after certificate publication is local and idempotent.
func TestResumeNATSBootstrapCertificateAcceptsSavedIdentityWithoutBootstrapCredential(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed endpoint identity storage is Linux-only")
	}
	t.Setenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN", "")
	now := time.Now().UTC()
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	cfg := Config{
		DeviceID:    testNATSDeviceID,
		DeviceToken: strings.Repeat("a", 64),
	}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatalf("prepare protected endpoint identity: %v", err)
	}
	privateKeyPEM, exists, err := inspectProtectedIdentityFile(cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
	if err != nil || !exists {
		t.Fatalf("inspect protected endpoint private key: exists=%v err=%v", exists, err)
	}
	certificatePEM := endpointCertificateTestChain(t, cfg.DeviceID, privateKeyPEM, now, nil)
	if err := writeProtectedIdentityFileExclusive(cfg.DeviceCertificateFile, certificatePEM, maxEndpointDeviceCertificateBytes); err != nil {
		t.Fatalf("store fixture endpoint certificate: %v", err)
	}
	if err := syncIdentityDirectory(filepath.Dir(cfg.DeviceCertificateFile)); err != nil {
		t.Fatalf("sync endpoint identity directory: %v", err)
	}
	if err := saveConfig(configPath, cfg); err != nil {
		t.Fatalf("persist endpoint identity paths: %v", err)
	}

	client := &Client{cfg: cfg, natsBootstrapEnrollment: true}
	if err := client.resumeNATSBootstrapCertificate(configPath); err != nil {
		t.Fatalf("valid saved certificate should recover without a bootstrap credential or NATS request: %v", err)
	}
	stored, exists, err := inspectProtectedIdentityFile(cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
	if err != nil || !exists {
		t.Fatalf("saved certificate was not retained: exists=%v err=%v", exists, err)
	}
	if string(stored) != string(certificatePEM) {
		t.Fatal("local recovery replaced the already-published endpoint certificate")
	}
	if client.cfg.bootstrapToken != "" {
		t.Fatal("local certificate recovery retained the temporary bootstrap credential")
	}
}

// TestResumeNATSBootstrapCertificateFailsClosedWithoutCertificate checks that
// a missing certificate cannot silently complete recovery without a temporary
// credential and the authenticated NATS issuance path.
func TestResumeNATSBootstrapCertificateFailsClosedWithoutCertificate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed endpoint identity storage is Linux-only")
	}
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	cfg := Config{
		DeviceID:    testNATSDeviceID,
		DeviceToken: strings.Repeat("a", 64),
	}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatalf("prepare protected endpoint identity: %v", err)
	}
	client := &Client{cfg: cfg, natsBootstrapEnrollment: true}
	err := client.resumeNATSBootstrapCertificate(configPath)
	if err == nil || !strings.Contains(err.Error(), "temporary EURYPHOS_AGENT_BOOTSTRAP_TOKEN is required") {
		t.Fatalf("missing certificate without bootstrap credential was not rejected: %v", err)
	}
}
