package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestLiveDeviceMTLSQualification is opt-in and intended for a disposable
// Debian 13 endpoint after both server and Agent mTLS changes are deployed.
// It never prints the device token or private key.
func TestLiveDeviceMTLSQualification(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("live mTLS qualification currently targets Linux endpoints")
	}
	configPath := strings.TrimSpace(os.Getenv("EURYPHOS_MTLS_TEST_CONFIG"))
	if configPath == "" {
		t.Skip("set EURYPHOS_MTLS_TEST_CONFIG to an enrolled, approved test endpoint config")
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read qualification config: %v", err)
	}
	var cfg Config
	if err := json.Unmarshal(configBytes, &cfg); err != nil {
		t.Fatalf("decode qualification config: %v", err)
	}
	cfg.ServerURL = strings.TrimRight(cfg.ServerURL, "/")
	cfg.AgentAPIURL = strings.TrimRight(cfg.AgentAPIURL, "/")
	if cfg.AgentAPIURL == "" {
		t.Fatal("qualification config must set agent_api_url; legacy bearer mode is not a valid mTLS qualification")
	}
	if err := validateAgentMTLSURLs(cfg.ServerURL, cfg.AgentAPIURL); err != nil {
		t.Fatalf("invalid live mTLS endpoint configuration: %v", err)
	}
	if !validEndpointDeviceID(cfg.DeviceID) || cfg.DeviceToken == "" ||
		cfg.DevicePrivateKeyFile == "" || cfg.DeviceCertificateFile == "" {
		t.Fatal("qualification config is missing its device identity or protected certificate paths")
	}

	privateKeyPEM, hasKey, err := inspectProtectedIdentityFile(cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
	if err != nil || !hasKey {
		t.Fatalf("protected device private key is unavailable: %v", err)
	}
	chainPEM, hasChain, err := inspectProtectedIdentityFile(cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
	if err != nil || !hasChain {
		t.Fatalf("protected device certificate chain is unavailable: %v", err)
	}
	if err := validateEndpointDeviceCertificate(cfg.DeviceID, privateKeyPEM, chainPEM, time.Now().UTC()); err != nil {
		t.Fatalf("local device certificate validation failed: %v", err)
	}

	legacyHTTP, err := newHTTPClientWithCAFile(cfg.ServerCAFile)
	if err != nil {
		t.Fatalf("initialize HTTPS trust: %v", err)
	}
	client := &Client{cfg: cfg, http: legacyHTTP, configPath: configPath}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	heartbeat := map[string]any{
		"hostname": "euryphos-mtls-qualification",
		"os_family": "linux",
		"os_version": "Debian 13 qualification",
	}
	if err := client.request(ctx, http.MethodPost,
		"/api/v1/devices/"+cfg.DeviceID+"/heartbeat", heartbeat, nil, cfg.DeviceToken); err != nil {
		t.Fatalf("valid certificate did not authenticate to the dedicated Agent API: %v", err)
	}

	wrongDeviceErr := client.request(ctx, http.MethodPost,
		"/api/v1/devices/qualification-wrong-device/heartbeat", heartbeat, nil, cfg.DeviceToken)
	var statusErr *HTTPStatusError
	if !errors.As(wrongDeviceErr, &statusErr) || statusErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong-device URI/path binding should return HTTP 401, got %v", wrongDeviceErr)
	}

	// Point a second client at a deliberately absent certificate file. The
	// dedicated request must fail locally during TLS client-certificate
	// selection; the legacy HTTPS client must not receive a bearer retry.
	missingCertificateConfig := cfg
	missingCertificateConfig.DeviceCertificateFile = filepath.Join(t.TempDir(), "missing-client-certificate.pem")
	missingCertificateClient := &Client{cfg: missingCertificateConfig, http: legacyHTTP, configPath: configPath}
	missingCertificateErr := missingCertificateClient.request(ctx, http.MethodPost,
		"/api/v1/devices/"+cfg.DeviceID+"/heartbeat", heartbeat, nil, cfg.DeviceToken)
	if missingCertificateErr == nil {
		t.Fatal("missing client certificate unexpectedly succeeded or fell back to bearer authentication")
	}

	// Confirm the browser HTTPS origin remains reachable without presenting a
	// device certificate. This checks listener separation from the mTLS API.
	browserResponse, err := legacyHTTP.Get(cfg.ServerURL + "/")
	if err != nil {
		t.Fatalf("browser HTTPS origin was affected by Agent mTLS: %v", err)
	}
	defer browserResponse.Body.Close()
	if browserResponse.StatusCode >= http.StatusInternalServerError {
		t.Fatalf("browser HTTPS origin returned HTTP %d", browserResponse.StatusCode)
	}
}
