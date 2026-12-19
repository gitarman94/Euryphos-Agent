package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

type agentServerCRLTestAuthority struct {
	rootPEM   []byte
	issuerPEM []byte
	issuer    *x509.Certificate
	issuerKey *ecdsa.PrivateKey
	serverPair tls.Certificate
	serverLeaf *x509.Certificate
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

func newAgentServerCRLTestAuthority(t *testing.T) *agentServerCRLTestAuthority {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "Euryphos Test Root"},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(48 * time.Hour),
		IsCA: true,
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{CommonName: "Euryphos Online Issuing Intermediate"},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(36 * time.Hour),
		IsCA: true,
		BasicConstraintsValid: true,
		MaxPathLen: 0,
		MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{5, 6, 7, 8},
		AuthorityKeyId: root.SubjectKeyId,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, root, &issuerKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	issuerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	brokerURI, err := url.Parse("spiffe://euryphos/deployment-01/broker-01/nats")
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject: pkix.Name{CommonName: "agent.example.test"},
		NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(12 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		URIs: []*url.URL{brokerURI},
		AuthorityKeyId: issuer.SubjectKeyId,
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, issuer, &serverKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	serverLeaf, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	serverKeyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	serverChain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}),
		issuerPEM...,
	)
	serverKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKeyDER})
	serverPair, err := tls.X509KeyPair(serverChain, serverKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &agentServerCRLTestAuthority{
		rootPEM: rootPEM,
		issuerPEM: issuerPEM,
		issuer: issuer,
		issuerKey: issuerKey,
		serverPair: serverPair,
		serverLeaf: serverLeaf,
	}
}

func (a *agentServerCRLTestAuthority) rootCertificate() *x509.Certificate {
	block, _ := pem.Decode(a.rootPEM)
	if block == nil {
		return nil
	}
	root, _ := x509.ParseCertificate(block.Bytes)
	return root
}

func (a *agentServerCRLTestAuthority) makeCRL(t *testing.T, number int64, revokeServer bool) []byte {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	entries := []x509.RevocationListEntry{}
	if revokeServer {
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber: new(big.Int).Set(a.serverLeaf.SerialNumber),
			RevocationTime: now.Add(-time.Minute),
			ReasonCode: 1,
		})
	}
	template := &x509.RevocationList{
		Number: big.NewInt(number),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, a.issuer, a.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func (a *agentServerCRLTestAuthority) makeFutureCRL(t *testing.T, number int64) []byte {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.RevocationList{
		Number: big.NewInt(number),
		ThisUpdate: now.Add(10 * time.Minute),
		NextUpdate: now.Add(24 * time.Hour),
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, a.issuer, a.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func tamperAgentServerCRLSignature(t *testing.T, crlPEM []byte) []byte {
	t.Helper()
	block, rest := pem.Decode(crlPEM)
	if block == nil || block.Type != "X509 CRL" || len(block.Bytes) == 0 || len(rest) != 0 {
		t.Fatal("test CRL PEM is not a single X509 CRL block")
	}
	der := append([]byte(nil), block.Bytes...)
	der[len(der)-1] ^= 0x01
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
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

	futureCRL := fixture.state.authority.makeFutureCRL(t, 3)
	invalidSignatureCRL := tamperAgentServerCRLSignature(
		t, fixture.state.authority.makeCRL(t, 4, false),
	)
	negativeCases := []struct {
		name string
		crl []byte
		missing bool
	}{
		{name: "missing", missing: true},
		{name: "future dated", crl: futureCRL},
		{name: "invalid signature", crl: invalidSignatureCRL},
	}
	for _, tc := range negativeCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.missing {
				if err := os.Remove(fixture.crlPath); err != nil {
					t.Fatalf("remove protected CRL for missing-file regression: %v", err)
				}
			} else if err := atomicReplaceEndpointDeviceServerCRL(fixture.crlPath, tc.crl); err != nil {
				t.Fatalf("publish %s test CRL: %v", tc.name, err)
			}
			if err := tlsConfig.VerifyConnection(state); err == nil {
				t.Fatalf("Agent NATS TLS accepted %s CRL material", tc.name)
			}
		})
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
