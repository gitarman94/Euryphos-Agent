package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type endpointDeviceServerCRLResponse struct {
	ProtocolVersion int `json:"protocol_version"`
	Status string `json:"status"`
	IssuerCertificatePEM string `json:"issuer_certificate_pem"`
	CRLPEM string `json:"crl_pem"`
	Number string `json:"number"`
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update"`
	RevokedCount int `json:"revoked_count"`
}

type agentServerCRLTestState struct {
	authority          *agentServerCRLTestAuthority
	crlPEM             []byte
	crlRequests        int
	crlRefreshes       int
	heartbeatRequests  int
	bearerRequests     int
}

type agentServerCRLTestFixture struct {
	client  *Client
	server  *httptest.Server
	state   *agentServerCRLTestState
	crlPath string
}

func newAgentDeviceCRLTestFixture(t *testing.T, number int64, revokeServer bool) *agentServerCRLTestFixture {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device mTLS identity is Linux-only")
	}
	authority := newAgentServerCRLTestAuthority(t)
	configDir := makeSecureIdentityTestDir(t)
	configPath := filepath.Join(configDir, "agent.json")
	deviceID := "device_crl_test_123"
	cfg := Config{
		ServerURL: "https://unused-server.example.test",
		DeviceID: deviceID,
		DeviceToken: "device-token",
	}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	privateKeyPEM, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	deviceChain := endpointCertificateTestChain(t, deviceID, privateKeyPEM, time.Now().UTC(), nil)
	if err := writeProtectedIdentityFileExclusive(cfg.DeviceCertificateFile, deviceChain, maxEndpointDeviceCertificateBytes); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(configDir, "server-ca.pem")
	if err := os.WriteFile(caPath, authority.rootPEM, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.ServerCAFile = caPath
	state := &agentServerCRLTestState{
		authority: authority,
		crlPEM: authority.makeCRL(t, number, revokeServer),
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			state.bearerRequests++
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "device mTLS client certificate required", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/devices/"+deviceID+"/identity/revocation-list":
			state.crlRequests++
			_, metadata, err := inspectEndpointDeviceServerCRL(
				state.crlPEM, authority.issuer, time.Now().UTC(), false,
			)
			if err != nil {
				http.Error(w, "invalid test CRL", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(endpointDeviceServerCRLResponse{
				ProtocolVersion: endpointDeviceServerCRLProtocolVersion,
				Status: "current",
				IssuerCertificatePEM: string(authority.issuerPEM),
				CRLPEM: string(state.crlPEM),
				Number: metadata.Number.String(),
				ThisUpdate: metadata.ThisUpdate,
				NextUpdate: metadata.NextUpdate,
				RevokedCount: metadata.RevokedCount,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/"+deviceID+"/heartbeat":
			state.heartbeatRequests++
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates: []tls.Certificate{authority.serverPair},
		ClientAuth: tls.RequireAnyClientCert,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	cfg.AgentAPIURL = server.URL
	crlPath, err := endpointDeviceServerCRLPath(configPath)
	if err != nil {
		t.Fatal(err)
	}
	return &agentServerCRLTestFixture{
		client: &Client{cfg: cfg, http: &http.Client{Timeout: 5 * time.Second}, configPath: configPath},
		server: server,
		state: state,
		crlPath: crlPath,
	}
}

func TestAgentNATSTLSRejectsCRLRevokedBroker(t *testing.T) {
	fixture := newAgentDeviceCRLTestFixture(t, 1, false)
	if err := writeProtectedIdentityFileExclusive(fixture.crlPath, fixture.state.crlPEM, maxEndpointDeviceServerCRLBytes); err != nil {
		t.Fatalf("provision current signed Server CRL: %v", err)
	}
	config := AgentNATSConfig{
		URL: "wss://127.0.0.1:443",
		ServerName: "127.0.0.1",
		CAFile: fixture.client.cfg.ServerCAFile,
		DeploymentID: "deployment-01",
		BrokerIdentities: []string{"spiffe://euryphos/deployment-01/broker-01/nats"},
		DeviceID: fixture.client.cfg.DeviceID,
		DevicePrivateKeyFile: fixture.client.cfg.DevicePrivateKeyFile,
		DeviceCertificateFile: fixture.client.cfg.DeviceCertificateFile,
		CRLFile: fixture.crlPath,
		UseDeviceCertificate: true,
	}
	tlsConfig, err := newAgentNATSTLSConfig(config)
	if err != nil {
		t.Fatalf("construct CRL-enforcing NATS TLS config: %v", err)
	}
	state := tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{fixture.state.authority.serverLeaf, fixture.state.authority.issuer},
		VerifiedChains: [][]*x509.Certificate{{
			fixture.state.authority.serverLeaf,
			fixture.state.authority.issuer,
			fixture.state.authority.rootCertificate(),
		}},
	}
	if err := tlsConfig.VerifyConnection(state); err != nil {
		t.Fatalf("current non-revoking CRL rejected a valid NATS broker: %v", err)
	}
	revoked := fixture.state.authority.makeCRL(t, 2, true)
	if err := atomicReplaceEndpointDeviceServerCRL(fixture.crlPath, revoked); err != nil {
		t.Fatalf("publish higher-numbered CRL revoking NATS broker: %v", err)
	}
	if err := tlsConfig.VerifyConnection(state); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("NATS broker TLS accepted a certificate revoked by the protected CRL: %v", err)
	}
}

func TestNATSBootstrapServerCRLRejectsNumberRollback(t *testing.T) {
	fixture := newAgentDeviceCRLTestFixture(t, 2, false)
	metadata := func(crl []byte) endpointDeviceServerCRLMetadata {
		_, value, err := inspectEndpointDeviceServerCRL(crl, fixture.state.authority.issuer, time.Now().UTC(), false)
		if err != nil { t.Fatal(err) }
		return value
	}
	current := metadata(fixture.state.crlPEM)
	response := natsBootstrapCertificateResponse{
		ServerCRLProtocolVersion: 1,
		ServerCRLIssuerCertificatePEM: string(fixture.state.authority.issuerPEM),
		ServerCRLPEM: string(fixture.state.crlPEM),
		ServerCRLNumber: current.Number.String(),
		ServerCRLThisUpdate: current.ThisUpdate,
		ServerCRLNextUpdate: current.NextUpdate,
		ServerCRLRevokedCount: current.RevokedCount,
	}
	if err := installNATSBootstrapServerCRL(fixture.crlPath, response); err != nil {
		t.Fatalf("install current NATS bootstrap CRL: %v", err)
	}
	before, exists, err := inspectProtectedIdentityFile(fixture.crlPath, maxEndpointDeviceServerCRLBytes)
	if err != nil || !exists { t.Fatalf("read initial protected CRL: exists=%v err=%v", exists, err) }
	rollback := fixture.state.authority.makeCRL(t, 1, false)
	old := metadata(rollback)
	response.ServerCRLPEM = string(rollback)
	response.ServerCRLNumber = old.Number.String()
	response.ServerCRLThisUpdate = old.ThisUpdate
	response.ServerCRLNextUpdate = old.NextUpdate
	response.ServerCRLRevokedCount = old.RevokedCount
	if err := installNATSBootstrapServerCRL(fixture.crlPath, response); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("NATS bootstrap CRL number rollback was not rejected: %v", err)
	}
	after, _, err := inspectProtectedIdentityFile(fixture.crlPath, maxEndpointDeviceServerCRLBytes)
	if err != nil || !bytes.Equal(before, after) { t.Fatal("CRL rollback replaced the newer protected list") }
}

func TestEndpointDeviceServerCRLRejectsStaleMalformedAndWrongIssuer(t *testing.T) {
	authority := newAgentServerCRLTestAuthority(t)
	now := time.Now().UTC()
	current := authority.makeCRL(t, 1, false)
	if _, _, err := inspectEndpointDeviceServerCRL(current, authority.issuer, now, false); err != nil {
		t.Fatalf("valid CRL rejected: %v", err)
	}
	staleTemplate := &x509.RevocationList{
		Number: big.NewInt(2),
		ThisUpdate: now.Add(-3 * time.Hour),
		NextUpdate: now.Add(-time.Hour),
	}
	staleDER, err := x509.CreateRevocationList(rand.Reader, staleTemplate, authority.issuer, authority.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	stale := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: staleDER})
	if _, _, err := inspectEndpointDeviceServerCRL(stale, authority.issuer, now, false); err == nil {
		t.Fatal("stale CRL was accepted")
	}
	if _, _, err := inspectEndpointDeviceServerCRL([]byte("bad"), authority.issuer, now, false); err == nil {
		t.Fatal("malformed CRL was accepted")
	}
	other := newAgentServerCRLTestAuthority(t)
	if _, _, err := inspectEndpointDeviceServerCRL(current, other.issuer, now, false); err == nil {
		t.Fatal("CRL from another issuer was accepted")
	}
}
