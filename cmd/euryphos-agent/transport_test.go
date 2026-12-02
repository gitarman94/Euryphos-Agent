package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateServerURL(t *testing.T) {
	tests := []struct {
		name      string
		serverURL string
		wantErr   bool
	}{
		{name: "https", serverURL: "https://euryphos.example.com"},
		{name: "https with port", serverURL: "https://euryphos.example.com:8443"},
		{name: "https root slash", serverURL: "https://euryphos.example.com/"},
		{name: "http always denied", serverURL: "http://euryphos.example.com", wantErr: true},
		{name: "http with port always denied", serverURL: "http://192.0.2.10:8080", wantErr: true},
		{name: "unsupported scheme", serverURL: "ftp://euryphos.example.com", wantErr: true},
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
			err := validateServerURL(tt.serverURL)
			if tt.wantErr && err == nil {
				t.Fatalf("validateServerURL(%q) unexpectedly succeeded", tt.serverURL)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("validateServerURL(%q) returned unexpected error: %v", tt.serverURL, err)
			}
		})
	}
}

func TestLegacyHTTPConfigFailsClosedEvenWithOldException(t *testing.T) {
	var cfg Config
	if err := json.Unmarshal([]byte(`{"server_url":"http://192.0.2.10","allow_insecure_http":true}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := validateServerURL(cfg.ServerURL); err == nil {
		t.Fatal("legacy HTTP configuration must be rejected even if it contains the retired exception field")
	}
}

func TestTransportValidationErrorIsActionable(t *testing.T) {
	err := validateServerURL("http://192.0.2.10")
	if err == nil || !strings.Contains(err.Error(), "HTTPS") || !strings.Contains(err.Error(), "never permitted") {
		t.Fatalf("expected actionable HTTP rejection, got %v", err)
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
