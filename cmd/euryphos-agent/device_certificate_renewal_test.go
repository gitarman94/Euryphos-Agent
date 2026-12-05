package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type renewalRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip renewalRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func TestEndpointDeviceCertificateRenewalStagesSeparateIdentityAndRetries(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("protected file-backed endpoint identity is Linux-only")
	}
	now := time.Now().UTC()
	const deviceID = "device_rotation_stage_123"
	configDir := makeSecureIdentityTestDir(t)
	configPath := filepath.Join(configDir, "agent.json")
	cfg := Config{
		ServerURL: "https://enrollment.euryphos.test",
		AgentAPIURL: "https://agent-mtls.euryphos.test:8443",
		DeviceID: deviceID,
		DeviceToken: "device-enrollment-token",
	}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	activePrivateKeyPEM, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	activeChainPEM := endpointCertificateTestChain(t, deviceID, activePrivateKeyPEM, now, nil)
	if err := writeProtectedIdentityFileExclusive(cfg.DeviceCertificateFile, activeChainPEM, maxEndpointDeviceCertificateBytes); err != nil {
		t.Fatal(err)
	}
	activeLeaf, activeFingerprint, _, err := endpointCertificateMetadata(activeChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateEndpointDeviceCertificate(deviceID, activePrivateKeyPEM, activeChainPEM, now); err != nil {
		t.Fatalf("test active certificate invalid: %v", err)
	}
	activeKeyBefore, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	activeCSRBefore, err := os.ReadFile(cfg.DeviceCSRFile)
	if err != nil {
		t.Fatal(err)
	}
	activeChainBefore, err := os.ReadFile(cfg.DeviceCertificateFile)
	if err != nil {
		t.Fatal(err)
	}

	requestCount := 0
	var firstCSR []byte
	var stagedChainPEM []byte
	var stagedKeyPEM []byte
	const rotationID = "12345678-1234-4234-8234-123456789abc"
	agentTransport := renewalRoundTripper(func(request *http.Request) (*http.Response, error) {
		requestCount++
		if request.Method != http.MethodPost || request.URL.Scheme != "https" ||
			request.URL.Host != "agent-mtls.euryphos.test:8443" ||
			request.URL.Path != "/api/v1/devices/"+deviceID+"/identity/certificate/renewal" {
			t.Errorf("renewal request did not use the dedicated Agent mTLS origin: %s %s", request.Method, request.URL.String())
		}
		if authorization := request.Header.Get("Authorization"); authorization != "" {
			t.Errorf("mTLS renewal request unexpectedly included Authorization header %q", authorization)
		}
		var body struct {
			CSRPEM string `json:"csr_pem"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatalf("decode renewal CSR: %v", err)
		}
		renewalKeyPath, renewalCSRPath, _, err := endpointDeviceRenewalPaths(configPath)
		if err != nil {
			t.Fatal(err)
		}
		stagedKeyOnDisk, hasStagedKey, err := inspectProtectedIdentityFile(renewalKeyPath, maxDevicePrivateKeyBytes)
		if err != nil || !hasStagedKey {
			t.Fatalf("staged renewal private key unavailable: exists=%v err=%v", hasStagedKey, err)
		}
		stagedCSROnDisk, hasStagedCSR, err := inspectProtectedIdentityFile(renewalCSRPath, maxDeviceCSRBytes)
		if err != nil || !hasStagedCSR {
			t.Fatalf("staged renewal CSR unavailable: exists=%v err=%v", hasStagedCSR, err)
		}
		if string(stagedCSROnDisk) != body.CSRPEM {
			t.Error("renewal request CSR does not match the protected staged CSR")
		}
		if err := validateEndpointDeviceCSR(deviceID, stagedKeyOnDisk, []byte(body.CSRPEM)); err != nil {
			t.Fatalf("renewal CSR does not match staged private key: %v", err)
		}
		if requestCount == 1 {
			firstCSR = append([]byte(nil), body.CSRPEM...)
			stagedKeyPEM = append([]byte(nil), stagedKeyOnDisk...)
			stagedChainPEM = endpointCertificateTestChain(t, deviceID, stagedKeyPEM, now, func(certificate *x509.Certificate) {
				certificate.NotAfter = now.Add(18 * time.Hour)
			})
		} else if string(firstCSR) != body.CSRPEM {
			t.Error("renewal retry changed the staged CSR")
		}

		leaf, fingerprint, serial, err := endpointCertificateMetadata(stagedChainPEM)
		if err != nil {
			t.Fatalf("inspect staged certificate metadata: %v", err)
		}
		response := map[string]any{
			"status": "staged",
			"device_id": deviceID,
			"rotation_id": rotationID,
			"certificate_chain_pem": string(stagedChainPEM),
			"fingerprint_sha256": fingerprint,
			"serial_number": serial,
			"previous_fingerprint_sha256": activeFingerprint,
			"issued_at": leaf.NotBefore.UTC().Format(time.RFC3339Nano),
			"expires_at": leaf.NotAfter.UTC().Format(time.RFC3339Nano),
			"idempotent": requestCount > 1,
		}
		data, err := json.Marshal(response)
		if err != nil {
			t.Fatalf("marshal staged renewal response: %v", err)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(string(data))),
			Request: request,
		}, nil
	})
	legacyTransport := renewalRoundTripper(func(request *http.Request) (*http.Response, error) {
		t.Errorf("renewal unexpectedly used the enrollment/legacy HTTP client: %s %s", request.Method, request.URL.String())
		return nil, context.Canceled
	})
	client := &Client{
		cfg: cfg,
		http: &http.Client{Transport: legacyTransport},
		agentHTTP: &http.Client{Transport: agentTransport},
		configPath: configPath,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if err := client.ensureEndpointDeviceCertificate(ctx); err != nil {
		t.Fatalf("first staged renewal attempt failed: %v", err)
	}
	if client.cfg.DeviceCertificateRotationID != rotationID {
		t.Fatalf("persisted rotation ID=%q, want %q", client.cfg.DeviceCertificateRotationID, rotationID)
	}
	if err := client.ensureEndpointDeviceCertificate(ctx); err != nil {
		t.Fatalf("idempotent staged renewal retry failed: %v", err)
	}
	if requestCount != 2 {
		t.Fatalf("renewal endpoint called %d times, want 2 idempotent attempts", requestCount)
	}

	renewalKeyPath, renewalCSRPath, renewalCertificatePath, err := endpointDeviceRenewalPaths(configPath)
	if err != nil {
		t.Fatal(err)
	}
	stagedKeyOnDisk, keyExists, err := inspectProtectedIdentityFile(renewalKeyPath, maxDevicePrivateKeyBytes)
	if err != nil || !keyExists {
		t.Fatalf("staged private key missing: exists=%v err=%v", keyExists, err)
	}
	stagedCSROnDisk, csrExists, err := inspectProtectedIdentityFile(renewalCSRPath, maxDeviceCSRBytes)
	if err != nil || !csrExists {
		t.Fatalf("staged CSR missing: exists=%v err=%v", csrExists, err)
	}
	stagedChainOnDisk, certificateExists, err := inspectProtectedIdentityFile(renewalCertificatePath, maxEndpointDeviceCertificateBytes)
	if err != nil || !certificateExists {
		t.Fatalf("staged certificate missing: exists=%v err=%v", certificateExists, err)
	}
	if err := validateEndpointDeviceCSR(deviceID, stagedKeyOnDisk, stagedCSROnDisk); err != nil {
		t.Fatalf("stored staged CSR does not match staged key: %v", err)
	}
	if err := validateEndpointDeviceCertificate(deviceID, stagedKeyOnDisk, stagedChainOnDisk, time.Now().UTC()); err != nil {
		t.Fatalf("stored staged certificate does not match staged key: %v", err)
	}
	stagedLeaf, stagedFingerprint, stagedSerial, err := endpointCertificateMetadata(stagedChainOnDisk)
	if err != nil {
		t.Fatal(err)
	}
	if !stagedLeaf.NotAfter.After(activeLeaf.NotAfter) || stagedFingerprint == activeFingerprint || stagedSerial == "" {
		t.Fatal("staged certificate did not create a distinct identity with a later expiry")
	}
	for _, path := range []string{renewalKeyPath, renewalCSRPath, renewalCertificatePath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("staged identity file %s mode=%#o, want 0600", filepath.Base(path), info.Mode().Perm())
		}
	}

	activeKeyAfter, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	activeCSRAfter, err := os.ReadFile(cfg.DeviceCSRFile)
	if err != nil {
		t.Fatal(err)
	}
	activeChainAfter, err := os.ReadFile(cfg.DeviceCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(activeKeyBefore) != string(activeKeyAfter) ||
		string(activeCSRBefore) != string(activeCSRAfter) ||
		string(activeChainBefore) != string(activeChainAfter) {
		t.Fatal("staged renewal modified one or more active identity files")
	}
}

func TestEndpointDeviceCertificateRenewalRejectsIncompleteStagedIdentity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("protected file-backed endpoint identity is Linux-only")
	}
	now := time.Now().UTC()
	const deviceID = "device_rotation_partial_123"
	configDir := makeSecureIdentityTestDir(t)
	configPath := filepath.Join(configDir, "agent.json")
	cfg := Config{ServerURL: "https://euryphos.test", AgentAPIURL: "https://unused-mtls.euryphos.test:8443", DeviceID: deviceID, DeviceToken: "enrollment-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	activeKey, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	activeChain := endpointCertificateTestChain(t, deviceID, activeKey, now, nil)
	if err := writeProtectedIdentityFileExclusive(cfg.DeviceCertificateFile, activeChain, maxEndpointDeviceCertificateBytes); err != nil {
		t.Fatal(err)
	}
	renewalKeyPath, _, _, err := endpointDeviceRenewalPaths(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeProtectedIdentityFileExclusive(renewalKeyPath, activeKey, maxDevicePrivateKeyBytes); err != nil {
		t.Fatal(err)
	}
	activeLeaf, _, _, err := endpointCertificateMetadata(activeChain)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{cfg: cfg, configPath: configPath}
	err = client.ensureEndpointDeviceCertificateRenewal(context.Background(), activeKey, activeChain, activeLeaf)
	if err == nil || !strings.Contains(err.Error(), "staged endpoint renewal files are incomplete") {
		t.Fatalf("partial staged identity was not rejected: %v", err)
	}
}
