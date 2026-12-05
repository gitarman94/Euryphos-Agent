package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeviceMTLSRequestUsesDedicatedListenerWithoutBearer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device mTLS identity is Linux-only")
	}
	now := time.Now().UTC()
	deviceID := "device_mtls_123"
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	cfg := Config{ServerURL: "https://legacy.euryphos.test", DeviceID: deviceID, DeviceToken: "legacy-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	privateKeyPEM, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	chain := endpointCertificateTestChain(t, deviceID, privateKeyPEM, now, nil)
	if err := writeProtectedIdentityFileExclusive(cfg.DeviceCertificateFile, chain, maxEndpointDeviceCertificateBytes); err != nil {
		t.Fatal(err)
	}

	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("device mTLS request must not include a bearer Authorization header")
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) < 1 {
			t.Error("dedicated Agent API request did not present a leaf client certificate")
		}
		if r.URL.Path != "/api/v1/devices/"+deviceID+"/heartbeat" {
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}, ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()

	cfg.AgentAPIURL = server.URL
	agentHTTP, err := newDeviceMTLSHTTPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	serverTransport := server.Client().Transport.(*http.Transport)
	agentTransport := agentHTTP.Transport.(*http.Transport)
	if agentTransport.TLSClientConfig.MinVersion != tls.VersionTLS13 || agentTransport.TLSClientConfig.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("Agent mTLS version range = %d-%d, want TLS 1.3 only", agentTransport.TLSClientConfig.MinVersion, agentTransport.TLSClientConfig.MaxVersion)
	}
	if len(agentTransport.TLSClientConfig.CurvePreferences) != 1 || agentTransport.TLSClientConfig.CurvePreferences[0] != tls.SecP384r1MLKEM1024 {
		t.Fatalf("Agent mTLS key exchanges = %v, want only SecP384r1MLKEM1024", agentTransport.TLSClientConfig.CurvePreferences)
	}
	agentTransport.TLSClientConfig.RootCAs = serverTransport.TLSClientConfig.RootCAs

	client := &Client{cfg: cfg, http: server.Client(), agentHTTP: agentHTTP, configPath: configPath}
	if err := client.request(context.Background(), http.MethodPost,
		"/api/v1/devices/"+deviceID+"/heartbeat", map[string]any{"hostname": "test"}, nil, cfg.DeviceToken); err != nil {
		t.Fatalf("mTLS request failed: %v", err)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("dedicated Agent API received %d requests, want 1", got)
	}
}

func TestDeviceMTLSDoesNotFallBackWhenCertificateMissing(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device mTLS identity is Linux-only")
	}
	deviceID := "device_mtls_missing"
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	cfg := Config{ServerURL: "https://legacy.euryphos.test", DeviceID: deviceID, DeviceToken: "legacy-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}

	var legacyRequests atomic.Int32
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		legacyRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer legacy.Close()

	mtls := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("mTLS endpoint must not receive a request without a client certificate")
		w.WriteHeader(http.StatusNoContent)
	}))
	mtls.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}, ClientAuth: tls.RequireAnyClientCert}
	mtls.StartTLS()
	defer mtls.Close()

	cfg.AgentAPIURL = mtls.URL
	agentHTTP, err := newDeviceMTLSHTTPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mtlsTransport := mtls.Client().Transport.(*http.Transport)
	agentTransport := agentHTTP.Transport.(*http.Transport)
	agentTransport.TLSClientConfig.RootCAs = mtlsTransport.TLSClientConfig.RootCAs

	client := &Client{cfg: cfg, http: legacy.Client(), agentHTTP: agentHTTP, configPath: configPath}
	err = client.request(context.Background(), http.MethodPost,
		"/api/v1/devices/"+deviceID+"/heartbeat", map[string]any{"hostname": "test"}, nil, cfg.DeviceToken)
	if err == nil {
		t.Fatal("request unexpectedly succeeded without a device certificate")
	}
	if got := legacyRequests.Load(); got != 0 {
		t.Fatalf("legacy bearer endpoint received %d fallback requests, want 0", got)
	}
}

func TestValidateAgentMTLSURLsRequiresHTTPSForBootstrap(t *testing.T) {
	if err := validateAgentMTLSURLs("http://legacy.euryphos.test", "https://agent.euryphos.test:8443"); err == nil {
		t.Fatal("mTLS configuration accepted an unencrypted enrollment/certificate origin")
	}
	if err := validateAgentMTLSURLs("https://euryphos.test", "http://agent.euryphos.test:8443"); err == nil {
		t.Fatal("mTLS configuration accepted an unencrypted dedicated Agent API URL")
	}
	if err := validateAgentMTLSURLs("https://euryphos.test", "https://agent.euryphos.test:8443"); err != nil {
		t.Fatalf("valid HTTPS mTLS endpoints rejected: %v", err)
	}
	if err := validateAgentMTLSURLs("http://test-lan.euryphos", ""); err != nil {
		t.Fatalf("legacy non-mTLS mode should not be changed by the mTLS validator: %v", err)
	}
}
