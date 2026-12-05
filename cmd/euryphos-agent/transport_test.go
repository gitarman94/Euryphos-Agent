package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateServerURL(t *testing.T) {
	tests := []struct {
		name             string
		serverURL        string
		allowInsecureHTTP bool
		wantErr          bool
	}{
		{name: "https", serverURL: "https://euryphos.example.com", wantErr: false},
		{name: "https with port", serverURL: "https://euryphos.example.com:8443", wantErr: false},
		{name: "https root slash", serverURL: "https://euryphos.example.com/", wantErr: false},
		{name: "http denied by default", serverURL: "http://euryphos.example.com", wantErr: true},
		{name: "http rejected even when legacy override is true", serverURL: "http://192.0.2.10:8080", allowInsecureHTTP: true, wantErr: true},
		{name: "http root slash rejected even when legacy override is true", serverURL: "http://192.0.2.10/", allowInsecureHTTP: true, wantErr: true},
		{name: "unsupported scheme", serverURL: "ftp://euryphos.example.com", allowInsecureHTTP: true, wantErr: true},
		{name: "relative URL", serverURL: "euryphos.example.com", wantErr: true},
		{name: "missing host", serverURL: "https://", wantErr: true},
		{name: "userinfo", serverURL: "https://user:password@euryphos.example.com", wantErr: true},
		{name: "path", serverURL: "https://euryphos.example.com/api", wantErr: true},
		{name: "query", serverURL: "https://euryphos.example.com?token=x", wantErr: true},
		{name: "empty query", serverURL: "https://euryphos.example.com?", wantErr: true},
		{name: "fragment", serverURL: "https://euryphos.example.com#api", wantErr: true},
		{name: "leading whitespace", serverURL: " https://euryphos.example.com", wantErr: true},
		{name: "invalid port", serverURL: "https://euryphos.example.com:bad", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateServerURL(tt.serverURL, tt.allowInsecureHTTP)
			if tt.wantErr && err == nil {
				t.Fatalf("validateServerURL(%q) unexpectedly succeeded", tt.serverURL)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("validateServerURL(%q) returned unexpected error: %v", tt.serverURL, err)
			}
		})
	}
}

func TestLegacyHTTPConfigFailsClosed(t *testing.T) {
	var cfg Config
	if err := json.Unmarshal([]byte(`{"server_url":"http://192.0.2.10"}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.AllowInsecureHTTP {
		t.Fatal("legacy config unexpectedly enabled unencrypted HTTP")
	}
	if err := validateServerURL(cfg.ServerURL, cfg.AllowInsecureHTTP); err == nil {
		t.Fatal("legacy HTTP config without explicit consent must be rejected")
	}

	if err := json.Unmarshal([]byte(`{"server_url":"http://192.0.2.10","allow_insecure_http":true}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.AllowInsecureHTTP {
		t.Fatal("explicit HTTP consent was not loaded from configuration")
	}
	if err := validateServerURL(cfg.ServerURL, cfg.AllowInsecureHTTP); err == nil {
		t.Fatal("legacy allow_insecure_http setting must not bypass the HTTPS-only requirement")
	}
}

func TestHTTPSDoesNotNeedInsecureHTTPConsent(t *testing.T) {
	cfg := Config{ServerURL: "https://euryphos.example.com"}
	if cfg.AllowInsecureHTTP {
		t.Fatal("insecure HTTP consent must default to false")
	}
	if err := validateServerURL(cfg.ServerURL, cfg.AllowInsecureHTTP); err != nil {
		t.Fatalf("HTTPS should be accepted without an exception: %v", err)
	}
}

func TestTransportValidationErrorIsActionable(t *testing.T) {
	err := validateServerURL("http://192.0.2.10", false)
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("expected actionable HTTPS-only rejection, got %v", err)
	}
}

func TestAgentHTTPClientDoesNotFollowRedirects(t *testing.T) {
	targetHit := make(chan struct{}, 1)
	insecureTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer insecureTarget.Close()

	secureServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, insecureTarget.URL+"/device", http.StatusFound)
	}))
	defer secureServer.Close()

	client := newHTTPClient()
	client.Transport = secureServer.Client().Transport
	response, err := client.Get(secureServer.URL)
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusFound {
		t.Fatalf("expected redirect response to be returned without following it, got %d", response.StatusCode)
	}
	select {
	case <-targetHit:
		t.Fatal("agent followed an HTTPS redirect to an unencrypted HTTP endpoint")
	default:
	}
}


func TestAgentHTTPSClientRequiresBrowserHybridTLS(t *testing.T) {
	client := newHTTPClientWithRoots(nil)
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatal("Agent HTTPS client must install an explicit TLS policy")
	}
	cfg := transport.TLSClientConfig
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("Agent HTTPS client TLS versions = 0x%04x..0x%04x, want TLS 1.3 only", cfg.MinVersion, cfg.MaxVersion)
	}
	if len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("Agent HTTPS client curve preferences = %v, want X25519 + ML-KEM-768 only", cfg.CurvePreferences)
	}
	if cfg.InsecureSkipVerify {
		t.Fatal("Agent HTTPS client must retain standard certificate and hostname verification")
	}
}


func TestAgentHTTPSClientNegotiatesBrowserHybridTLS(t *testing.T) {
	negotiated := make(chan *tls.ConnectionState, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("HTTPS request did not establish TLS")
		} else {
			negotiated <- r.TLS
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	server.StartTLS()
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := newHTTPClientWithRoots(roots)
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("hybrid HTTPS request failed: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("HTTPS response status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	state := <-negotiated
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated TLS profile = version 0x%04x, group %v; want TLS 1.3 with X25519 + ML-KEM-768", state.Version, state.CurveID)
	}
}
