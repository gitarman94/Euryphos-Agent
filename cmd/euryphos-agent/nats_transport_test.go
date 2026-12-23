package main

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"path/filepath"
)

const (
	testAgentBrokerURL = "wss://broker.example.test:443"
	testAgentBrokerName = "broker.example.test"
	testAgentDeployment = "deployment-01"
	testAgentBrokerURI = "spiffe://euryphos/deployment-01/broker-01/nats"
)

type agentBrokerFixture struct {
	root       *x509.Certificate
	rootPEM    []byte
	leaf       *x509.Certificate
	chainPEM   []byte
	keyPEM     []byte
	tlsPair    tls.Certificate
	roots      *x509.CertPool
}

func newAgentBrokerFixture(t *testing.T, dnsName, brokerURI string) agentBrokerFixture {
	t.Helper()
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject: pkix.Name{CommonName: "Euryphos test broker root"},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(48*time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA: true,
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

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parsedURI, err := url.Parse(brokerURI)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1002),
		Subject: pkix.Name{CommonName: "Euryphos NATS broker"},
		NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(24*time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames: []string{dnsName},
		URIs: []*url.URL{parsedURI},
		AuthorityKeyId: root.SubjectKeyId,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	chainPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), rootPEM...)
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return agentBrokerFixture{
		root: root, rootPEM: rootPEM, leaf: leaf, chainPEM: chainPEM,
		keyPEM: keyPEM, tlsPair: pair, roots: roots,
	}
}

func writeBrokerCAFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nats-broker-ca.pem")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func validAgentNATSConfig(t *testing.T, caPEM []byte) AgentNATSConfig {
	t.Helper()
	return AgentNATSConfig{
		URL: testAgentBrokerURL,
		ServerName: testAgentBrokerName,
		CAFile: writeBrokerCAFile(t, caPEM),
		DeploymentID: testAgentDeployment,
		BrokerIdentities: []string{testAgentBrokerURI},
	}
}

func TestAgentNATSBootstrapCredentialValidation(t *testing.T) {
	if err := validateAgentNATSBootstrapCredential(strings.Repeat("a", 32)); err != nil {
		t.Fatalf("minimum-length bootstrap credential rejected: %v", err)
	}
	if err := validateAgentNATSBootstrapCredential(strings.Repeat("a", 256)); err != nil {
		t.Fatalf("maximum-length bootstrap credential rejected: %v", err)
	}
	for _, invalid := range []string{
		strings.Repeat("a", 31),
		strings.Repeat("a", 257),
		strings.Repeat("a", 15) + " " + strings.Repeat("a", 16),
		strings.Repeat("a", 15) + "\t" + strings.Repeat("a", 16),
		strings.Repeat("a", 15) + "\n" + strings.Repeat("a", 16),
	} {
		if err := validateAgentNATSBootstrapCredential(invalid); err == nil {
			t.Errorf("invalid bootstrap credential was accepted: %q", invalid)
		}
	}
}

func TestValidateAgentNATSConfigRequiresWSSAndPinnedBrokerIdentity(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	valid := validAgentNATSConfig(t, fixture.rootPEM)
	if _, err := validateAgentNATSConfig(valid); err != nil {
		t.Fatalf("valid Agent NATS config rejected: %v", err)
	}
	cases := []struct {
		name string
		edit func(*AgentNATSConfig)
	}{
		{name: "unencrypted websocket", edit: func(c *AgentNATSConfig) { c.URL = "ws://broker.example.test:443" }},
		{name: "ordinary TLS socket", edit: func(c *AgentNATSConfig) { c.URL = "tls://broker.example.test:4222" }},
		{name: "URL credentials", edit: func(c *AgentNATSConfig) { c.URL = "wss://user:pass@broker.example.test:443" }},
		{name: "URL path", edit: func(c *AgentNATSConfig) { c.URL = "wss://broker.example.test:443/nats" }},
		{name: "URL query", edit: func(c *AgentNATSConfig) { c.URL = "wss://broker.example.test:443?token=x" }},
		{name: "missing explicit port", edit: func(c *AgentNATSConfig) { c.URL = "wss://broker.example.test" }},
		{name: "invalid server name", edit: func(c *AgentNATSConfig) { c.ServerName = "Broker.EXAMPLE.test" }},
		{name: "server name surrounding whitespace", edit: func(c *AgentNATSConfig) { c.ServerName = " broker.example.test " }},
		{name: "missing dedicated roots", edit: func(c *AgentNATSConfig) { c.CAFile = "" }},
		{name: "missing deployment binding", edit: func(c *AgentNATSConfig) { c.DeploymentID = "" }},
		{name: "missing broker allowlist", edit: func(c *AgentNATSConfig) { c.BrokerIdentities = nil }},
		{name: "duplicate broker identity", edit: func(c *AgentNATSConfig) { c.BrokerIdentities = append(c.BrokerIdentities, testAgentBrokerURI) }},
		{name: "different deployment URI", edit: func(c *AgentNATSConfig) { c.BrokerIdentities = []string{"spiffe://euryphos/other/broker-01/nats"} }},
		{name: "mixed deployment allowlist", edit: func(c *AgentNATSConfig) { c.BrokerIdentities = []string{testAgentBrokerURI, "spiffe://euryphos/other/broker-02/nats"} }},
		{name: "incorrect service URI", edit: func(c *AgentNATSConfig) { c.BrokerIdentities = []string{"spiffe://euryphos/deployment-01/broker-01/master"} }},
		{name: "noncanonical URI", edit: func(c *AgentNATSConfig) { c.BrokerIdentities = []string{"spiffe://euryphos/deployment-01/broker-01/nats/"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := valid
			config.BrokerIdentities = append([]string(nil), valid.BrokerIdentities...)
			tc.edit(&config)
			if _, err := validateAgentNATSConfig(config); err == nil {
				t.Fatal("invalid Agent NATS config was accepted")
			}
		})
	}
}

func TestNewAgentNATSTLSConfigEnforcesHybridTLSAndBrokerURI(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	config := validAgentNATSConfig(t, fixture.rootPEM)
	tlsConfig, err := newAgentNATSTLSConfig(config)
	if err != nil {
		t.Fatalf("construct Agent NATS TLS config: %v", err)
	}
	if tlsConfig.MinVersion != tls.VersionTLS13 || tlsConfig.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("TLS versions = 0x%04x..0x%04x, want TLS 1.3 only", tlsConfig.MinVersion, tlsConfig.MaxVersion)
	}
	if len(tlsConfig.CurvePreferences) != 1 || tlsConfig.CurvePreferences[0] != tls.SecP384r1MLKEM1024 {
		t.Fatalf("hybrid groups = %v, want P-384 + ML-KEM-1024 only", tlsConfig.CurvePreferences)
	}
	if tlsConfig.InsecureSkipVerify {
		t.Fatal("Agent NATS TLS must keep standard PKIX and DNS verification enabled")
	}
	if tlsConfig.ServerName != testAgentBrokerName {
		t.Fatalf("ServerName = %q, want %q", tlsConfig.ServerName, testAgentBrokerName)
	}
	state := tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{fixture.leaf, fixture.root},
		VerifiedChains: [][]*x509.Certificate{{fixture.leaf, fixture.root}},
	}
	if err := tlsConfig.VerifyConnection(state); err != nil {
		t.Fatalf("valid broker identity rejected: %v", err)
	}

	wrongURI := newAgentBrokerFixture(t, testAgentBrokerName, "spiffe://euryphos/deployment-01/attacker/nats")
	wrongState := tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{wrongURI.leaf, wrongURI.root},
		VerifiedChains: [][]*x509.Certificate{{wrongURI.leaf, wrongURI.root}},
	}
	if err := verifyAgentBrokerCertificate(
		wrongState.PeerCertificates, wrongState.VerifiedChains, wrongURI.roots,
		map[string]struct{}{testAgentBrokerURI: {}}, testAgentBrokerName, time.Now().UTC(),
	); err == nil {
		t.Fatal("broker with an unprovisioned SPIFFE URI was accepted")
	}
	if err := verifyAgentBrokerCertificate(
		state.PeerCertificates, state.VerifiedChains, fixture.roots,
		map[string]struct{}{testAgentBrokerURI: {}}, "different.example.test", time.Now().UTC(),
	); err == nil {
		t.Fatal("broker with a mismatched DNS SAN was accepted")
	}
}

func TestAgentNATSTLSHandshakeVerifiesDNSAndNegotiatesHybridPQC(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	config := validAgentNATSConfig(t, fixture.rootPEM)
	clientTLS, err := newAgentNATSTLSConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates: []tls.Certificate{fixture.tlsPair},
	}
	accepted := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			accepted <- acceptErr
			return
		}
		defer connection.Close()
		tlsConnection := tls.Server(connection, serverTLS)
		accepted <- tlsConnection.Handshake()
	}()

	raw, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(raw, clientTLS)
	if err := client.Handshake(); err != nil {
		t.Fatalf("hybrid broker TLS handshake failed: %v", err)
	}
	state := client.ConnectionState()
	_ = client.Close()
	if err := <-accepted; err != nil {
		t.Fatalf("test broker handshake failed: %v", err)
	}
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("negotiated TLS version/group = 0x%04x/%v, want TLS 1.3/P-384+ML-KEM-1024", state.Version, state.CurveID)
	}
}

func TestInspectAgentNATSTLSStateRequiresNegotiatedHybridProfileAndPinnedIdentity(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	valid := tls.ConnectionState{
		HandshakeComplete: true,
		Version:           tls.VersionTLS13,
		CipherSuite:       tls.TLS_AES_256_GCM_SHA384,
		CurveID:           tls.SecP384r1MLKEM1024,
		PeerCertificates:  []*x509.Certificate{fixture.leaf, fixture.root},
	}
	summary, err := inspectAgentNATSTLSState(valid, []string{testAgentBrokerURI})
	if err != nil {
		t.Fatalf("valid negotiated Agent NATS profile rejected: %v", err)
	}
	if summary.TLSVersion != "TLS1.3" || summary.KeyExchange != "SecP384r1MLKEM1024" ||
		summary.CipherSuite != "TLS_AES_256_GCM_SHA384" || summary.PeerIdentity != testAgentBrokerURI {
		t.Fatalf("unexpected negotiated TLS summary: %+v", summary)
	}

	missingURI := *fixture.leaf
	missingURI.URIs = nil
	tests := []struct {
		name  string
		state tls.ConnectionState
		allow []string
	}{
		{name: "incomplete handshake", state: func() tls.ConnectionState { s := valid; s.HandshakeComplete = false; return s }(), allow: []string{testAgentBrokerURI}},
		{name: "classical-only key exchange", state: func() tls.ConnectionState { s := valid; s.CurveID = tls.X25519; return s }(), allow: []string{testAgentBrokerURI}},
		{name: "wrong TLS version", state: func() tls.ConnectionState { s := valid; s.Version = tls.VersionTLS12; return s }(), allow: []string{testAgentBrokerURI}},
		{name: "unexpected peer identity", state: valid, allow: []string{"spiffe://euryphos/deployment-01/other/nats"}},
		{name: "missing peer certificate", state: func() tls.ConnectionState { s := valid; s.PeerCertificates = nil; return s }(), allow: []string{testAgentBrokerURI}},
		{name: "missing SPIFFE identity", state: func() tls.ConnectionState { s := valid; s.PeerCertificates = []*x509.Certificate{&missingURI, fixture.root}; return s }(), allow: []string{testAgentBrokerURI}},
		{name: "unknown cipher suite", state: func() tls.ConnectionState { s := valid; s.CipherSuite = 0xffff; return s }(), allow: []string{testAgentBrokerURI}},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := inspectAgentNATSTLSState(testCase.state, testCase.allow); err == nil {
				t.Fatal("invalid negotiated Agent NATS TLS state was accepted")
			}
		})
	}
}

func TestAgentNATSTLSRejectsClassicalOnlyBroker(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	config := validAgentNATSConfig(t, fixture.rootPEM)
	clientTLS, err := newAgentNATSTLSConfig(config)
	if err != nil {
		t.Fatalf("construct Agent NATS TLS config: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	// Deliberately offer only the classical X25519 group. The Agent is
	// restricted to SecP384r1MLKEM1024 and must not negotiate this peer.
	serverTLS := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		Certificates:     []tls.Certificate{fixture.tlsPair},
	}
	accepted := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			accepted <- acceptErr
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		accepted <- tls.Server(connection, serverTLS).Handshake()
	}()

	raw, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	client := tls.Client(raw, clientTLS)
	clientErr := client.Handshake()
	_ = client.Close()
	if clientErr == nil {
		t.Fatal("Agent accepted a classical-only broker; PQC-required TLS must fail closed")
	}
	if serverErr := <-accepted; serverErr == nil {
		t.Fatal("classical-only broker unexpectedly completed a TLS handshake")
	}
}


func TestAgentNATSTLSRejectsUnapprovedInspectionCA(t *testing.T) {
	trusted := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	// The unapproved peer deliberately has the correct DNS name, SPIFFE
	// identity and hybrid group. Only its issuing CA differs.
	unapproved := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	config := validAgentNATSConfig(t, trusted.rootPEM)
	clientTLS, err := newAgentNATSTLSConfig(config)
	if err != nil {
		t.Fatalf("construct Agent NATS TLS config: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverTLS := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates:     []tls.Certificate{unapproved.tlsPair},
	}
	accepted := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			accepted <- acceptErr
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		accepted <- tls.Server(connection, serverTLS).Handshake()
	}()

	raw, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	client := tls.Client(raw, clientTLS)
	clientErr := client.Handshake()
	_ = client.Close()
	if clientErr == nil {
		t.Fatal("Agent accepted a broker certificate signed by a CA absent from its dedicated trust bundle")
	}
	if serverErr := <-accepted; serverErr == nil {
		t.Fatal("unapproved CA peer unexpectedly completed the TLS handshake")
	}
}

func TestAgentNATSInboxIsPerSessionAndNarrowlyScoped(t *testing.T) {
	first, err := newAgentNATSInboxPrefix()
	if err != nil {
		t.Fatal(err)
	}
	second, err := newAgentNATSInboxPrefix()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("two Agent sessions received the same reply-inbox prefix")
	}
	permission, err := agentNATSInboxPermission(first)
	if err != nil {
		t.Fatal(err)
	}
	if permission != first+".*.*" || strings.Contains(permission, ">") ||
		permission == "_INBOX.>" || permission == "_INBOX.EURY.>" {
		t.Fatalf("reply-inbox permission is not session-scoped: %q", permission)
	}
	if _, err := agentNATSInboxPermission("_INBOX.>"); err == nil {
		t.Fatal("general NATS inbox access was accepted")
	}
}

func TestAgentNATSInboxSuffixRequiresSessionAndRequestTokens(t *testing.T) {
	valid := []string{
		"session_token.request_token",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ.0123456789abcdef",
	}
	for _, suffix := range valid {
		if !agentNATSInboxSuffix.MatchString(suffix) {
			t.Errorf("valid NATS request-mux suffix was rejected: %q", suffix)
		}
	}

	invalid := []string{
		"",
		"single-token",
		".request-token",
		"session-token.",
		"session-token.request-token.extra",
		"session-token.>",
		"session-token.*",
		"session token.request-token",
		strings.Repeat("a", 65) + ".request-token",
		"session-token." + strings.Repeat("b", 65),
	}
	for _, suffix := range invalid {
		if agentNATSInboxSuffix.MatchString(suffix) {
			t.Errorf("malformed NATS request-mux suffix was accepted: %q", suffix)
		}
	}
}

func TestLoadDedicatedBrokerCAPoolRejectsWritableAndNonCAFiles(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	writable := writeBrokerCAFile(t, fixture.rootPEM)
	if err := os.Chmod(writable, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDedicatedBrokerCAPool(writable); err == nil {
		t.Fatal("world-writable dedicated broker trust bundle was accepted")
	}

	nonCA := &x509.Certificate{
		SerialNumber: big.NewInt(2001),
		Subject: pkix.Name{CommonName: "not a CA"},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, nonCA, nonCA, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := writeBrokerCAFile(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if _, err := loadDedicatedBrokerCAPool(path); err == nil {
		t.Fatal("non-CA certificate was accepted as a dedicated broker trust root")
	}
}


func TestNATSRuntimeConfigurationIsRequired(t *testing.T) {
	for _, key := range agentNATSRuntimeEnvironmentKeys {
		t.Setenv(key, "")
	}
	if natsRuntimeConfigured() {
		t.Fatal("NATS runtime was enabled without explicit broker settings")
	}
	if runtime, err := startAgentNATSRuntime(context.Background(), &Client{}); err == nil || runtime != nil {
		t.Fatalf("unconfigured NATS runtime = (%v, %v), want an error and no runtime", runtime, err)
	}
}

func TestNATSRuntimeRejectsPartialBrokerConfiguration(t *testing.T) {
	for _, key := range agentNATSRuntimeEnvironmentKeys {
		t.Setenv(key, "")
	}
	t.Setenv("EURYPHOS_AGENT_NATS_URL", "wss://broker.example.test:443")
	if _, err := startAgentNATSRuntime(context.Background(), &Client{cfg: Config{DeviceID: "device"}}); err == nil {
		t.Fatal("partial NATS broker configuration was accepted")
	}
}

func TestNATSRuntimeRequiresContextAndClient(t *testing.T) {
	if _, err := startAgentNATSRuntime(nil, &Client{}); err == nil {
		t.Fatal("nil parent context was accepted")
	}
	if _, err := startAgentNATSRuntime(context.Background(), nil); err == nil {
		t.Fatal("nil Agent client was accepted")
	}
}

func TestAgentNATSBackoffIsBounded(t *testing.T) {
	values := []time.Duration{
		nextAgentNATSBackoff(0),
		nextAgentNATSBackoff(time.Second),
		nextAgentNATSBackoff(2 * time.Second),
		nextAgentNATSBackoff(16 * time.Second),
		nextAgentNATSBackoff(30 * time.Second),
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 30 * time.Second, 30 * time.Second}
	for i := range want {
		if values[i] != want[i] {
			t.Errorf("backoff[%d] = %s, want %s", i, values[i], want[i])
		}
	}
}

func TestWaitAgentNATSBackoffHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitAgentNATSBackoff(ctx, time.Hour) {
		t.Fatal("cancelled NATS runtime waited through its backoff")
	}
}

func TestSleepAgentContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepAgentContext(ctx, time.Hour) {
		t.Fatal("cancelled Agent service remained in its retry sleep")
	}
	if !sleepAgentContext(context.Background(), 0) {
		t.Fatal("zero-delay service wait should continue for a live context")
	}
}

