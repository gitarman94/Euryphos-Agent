package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
)

func TestDeviceMTLSRequestUsesDedicatedListenerWithoutBearer(t *testing.T) {
	fixture := newAgentDeviceCRLTestFixture(t, 1, false)
	fixture.client.serverCRLRefreshOverride = func(context.Context) error {
		fixture.state.crlRefreshes++
		return nil
	}
	deviceID := fixture.client.cfg.DeviceID
	if err := fixture.client.request(context.Background(), http.MethodPost,
		"/api/v1/devices/"+deviceID+"/heartbeat",
		map[string]any{"hostname": "test"}, nil, fixture.client.cfg.DeviceToken); err != nil {
		t.Fatalf("device mTLS request failed: %v", err)
	}
	if fixture.state.crlRefreshes != 1 || fixture.state.crlRequests != 0 || fixture.state.heartbeatRequests != 1 {
		t.Fatalf("unexpected requests: NATS CRL refreshes=%d HTTPS CRL requests=%d heartbeat=%d",
			fixture.state.crlRefreshes, fixture.state.crlRequests, fixture.state.heartbeatRequests)
	}
	if fixture.state.bearerRequests != 0 {
		t.Fatalf("device mTLS request sent %d bearer tokens", fixture.state.bearerRequests)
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
	mtls.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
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

func TestDeviceMTLSHTTPVerifyConnectionEnforcesProtectedServerCRL(t *testing.T) {
	fixture := newAgentDeviceCRLTestFixture(t, 1, false)
	agentHTTP, err := newDeviceMTLSHTTPClientWithCRL(fixture.client.cfg, fixture.crlPath)
	if err != nil {
		t.Fatalf("construct device mTLS HTTP client with CRL validation: %v", err)
	}
	transport, ok := agentHTTP.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.VerifyConnection == nil {
		t.Fatal("device mTLS HTTP transport did not install its protected-CRL VerifyConnection callback")
	}
	state := tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{
			fixture.state.authority.serverLeaf,
			fixture.state.authority.issuer,
		},
		VerifiedChains: [][]*x509.Certificate{{
			fixture.state.authority.serverLeaf,
			fixture.state.authority.issuer,
			fixture.state.authority.rootCertificate(),
		}},
	}
	verify := transport.TLSClientConfig.VerifyConnection
	if err := verify(state); err == nil {
		t.Fatal("device mTLS Server TLS accepted a missing protected CRL")
	}
	if err := writeProtectedIdentityFileExclusive(fixture.crlPath, fixture.state.crlPEM, maxEndpointDeviceServerCRLBytes); err != nil {
		t.Fatalf("provision current protected Server CRL: %v", err)
	}
	if err := verify(state); err != nil {
		t.Fatalf("current signed Server CRL rejected a valid Agent API Server certificate: %v", err)
	}

	revoked := fixture.state.authority.makeCRL(t, 2, true)
	if err := atomicReplaceEndpointDeviceServerCRL(fixture.crlPath, revoked); err != nil {
		t.Fatalf("publish higher-numbered CRL revoking Agent API Server certificate: %v", err)
	}
	if err := verify(state); err == nil {
		t.Fatal("device mTLS HTTP accepted an Agent API Server certificate revoked by the current protected CRL")
	}
}

