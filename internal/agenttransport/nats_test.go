package agenttransport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

type testPKI struct {
	roots *x509.CertPool
	server tls.Certificate
	client tls.Certificate
	serverPEM []byte
	serverKeyPEM []byte
	wrongEKUServer tls.Certificate
	wrongEKUClient tls.Certificate
	expiredServer tls.Certificate
	futureServer tls.Certificate
	clientPEM []byte
	clientKeyPEM []byte
	rootPEM []byte
}

func makeTestPKI(t *testing.T) testPKI {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "Euryphos test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24*time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IsCA: true, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil { t.Fatal(err) }
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil { t.Fatal(err) }
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE", Bytes:caDER})

	makeLeafWithValidity := func(serial int64, commonName, uri string, usage x509.ExtKeyUsage, notBefore, notAfter time.Time) (tls.Certificate, []byte, []byte) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil { t.Fatal(err) }
		parsedURI, err := url.Parse(uri)
		if err != nil { t.Fatal(err) }
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject: pkix.Name{CommonName: commonName},
			NotBefore: notBefore, NotAfter: notAfter,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{usage},
			URIs: []*url.URL{parsedURI},
			BasicConstraintsValid: true,
		}
		if usage == x509.ExtKeyUsageServerAuth {
			// The client matches the destination IP SAN, never this DNS SAN.
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			template.DNSNames = []string{"not-the-broker.example"}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
		if err != nil { t.Fatal(err) }
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil { t.Fatal(err) }
		certPEM := pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE", Bytes:der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY", Bytes:keyDER})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil { t.Fatal(err) }
		return pair, certPEM, keyPEM
	}
	makeLeaf := func(serial int64, commonName, uri string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		return makeLeafWithValidity(serial, commonName, uri, usage, now.Add(-time.Hour), now.Add(12*time.Hour))
	}
	serverURI := "spiffe://euryphos/deployment-01/nats-01/nats"
	server, serverPEM, serverKeyPEM := makeLeaf(2, "NATS server", serverURI, x509.ExtKeyUsageServerAuth)
	client, clientPEM, clientKeyPEM := makeLeaf(3, "Euryphos device", "urn:euryphos:device:test", x509.ExtKeyUsageClientAuth)
	wrongEKUServer, _, _ := makeLeaf(4, "Wrong EKU NATS server", serverURI, x509.ExtKeyUsageClientAuth)
	wrongEKUClient, _, _ := makeLeaf(7, "Wrong EKU device", "urn:euryphos:device:wrong-eku", x509.ExtKeyUsageServerAuth)
	expiredServer, _, _ := makeLeafWithValidity(5, "Expired NATS server", serverURI, x509.ExtKeyUsageServerAuth, now.Add(-24*time.Hour), now.Add(-12*time.Hour))
	futureServer, _, _ := makeLeafWithValidity(6, "Future NATS server", serverURI, x509.ExtKeyUsageServerAuth, now.Add(12*time.Hour), now.Add(24*time.Hour))
	return testPKI{roots:roots, server:server, client:client, serverPEM:serverPEM, serverKeyPEM:serverKeyPEM, wrongEKUServer:wrongEKUServer, wrongEKUClient:wrongEKUClient, expiredServer:expiredServer, futureServer:futureServer, clientPEM:clientPEM, clientKeyPEM:clientKeyPEM, rootPEM:rootPEM}
}

func startMutualTLSServer(t *testing.T, pki testPKI) (net.Listener, <-chan error) {
	return startMutualTLSServerWithCertificate(t, pki, pki.server)
}

func startMutualTLSServerWithCertificate(t *testing.T, pki testPKI, certificate tls.Certificate) (net.Listener, <-chan error) {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	server := tls.NewListener(raw, &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: pki.roots,
	})
	result := make(chan error, 1)
	go func() {
		conn, err := server.Accept()
		if err == nil {
			if tlsConn, ok := conn.(*tls.Conn); ok { err = tlsConn.Handshake() }
			_ = conn.Close()
		}
		result <- err
	}()
	return server, result
}

func TestTLSClientVerifiesIPAndSPIFFEIdentityWithoutDNSNameMatch(t *testing.T) {
	pki := makeTestPKI(t)
	listener, serverResult := startMutualTLSServer(t, pki)
	defer listener.Close()
	dialer := &tlsDialer{
		dialer: &net.Dialer{Timeout: 3*time.Second},
		handshakeTimeout: 3*time.Second,
		config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs: pki.roots,
			Certificates: []tls.Certificate{pki.client},
			ServerName: "",
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 { return errors.New("missing peer certificate") }
				for _, uri := range state.PeerCertificates[0].URIs {
					if uri.String() == "spiffe://euryphos/deployment-01/nats-01/nats" { return nil }
				}
				return errors.New("wrong service identity")
			},
		},
	}
	conn, err := dialer.Dial("tcp", listener.Addr().String())
	if err != nil { t.Fatalf("TLS chain verification without DNS SAN failed: %v", err) }
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.VerifiedChains) == 0 { t.Fatal("server certificate chain was not verified") }
	if len(state.PeerCertificates[0].DNSNames) != 1 || state.PeerCertificates[0].DNSNames[0] != "not-the-broker.example" {
		t.Fatal("test server certificate must carry a deliberately nonmatching DNS SAN")
	}
	if len(state.PeerCertificates[0].IPAddresses) != 1 || !state.PeerCertificates[0].IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatal("test server certificate must carry the destination IP SAN")
	}
	if dialer.config.ServerName != "" { t.Fatal("base TLS config must not inherit a DNS ServerName") }
	if dialer.config.InsecureSkipVerify { t.Fatal("InsecureSkipVerify must remain false") }
	_ = conn.Close()
	if err := <-serverResult; err != nil { t.Fatalf("server rejected device client certificate: %v", err) }
}

func TestTLSClientRejectsUntrustedServerCertificate(t *testing.T) {
	pki := makeTestPKI(t)
	listener, serverResult := startMutualTLSServer(t, pki)
	defer listener.Close()
	dialer := &tlsDialer{
		dialer: &net.Dialer{Timeout: 3*time.Second},
		handshakeTimeout: 3*time.Second,
		config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs: x509.NewCertPool(),
			Certificates: []tls.Certificate{pki.client},
			ServerName: "",
		},
	}
	if _, err := dialer.Dial("tcp", listener.Addr().String()); err == nil {
		t.Fatal("untrusted server certificate was accepted")
	}
	<-serverResult
}

func TestTLSClientRejectsMissingClientCertificate(t *testing.T) {
	pki := makeTestPKI(t)
	listener, serverResult := startMutualTLSServer(t, pki)
	defer listener.Close()
	dialer := &tlsDialer{
		dialer: &net.Dialer{Timeout: 3*time.Second},
		handshakeTimeout: 3*time.Second,
		config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pki.roots, ServerName: ""},
	}
	if _, err := dialer.Dial("tcp", listener.Addr().String()); err == nil {
		t.Fatal("server requiring a client certificate accepted an anonymous client")
	}
	<-serverResult
}

func TestTLSServerRejectsInvalidClientCertificate(t *testing.T) {
	pki := makeTestPKI(t)
	listener, serverResult := startMutualTLSServer(t, pki)
	defer listener.Close()
	dialer := &tlsDialer{
		dialer: &net.Dialer{Timeout: 3*time.Second},
		handshakeTimeout: 3*time.Second,
		config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs: pki.roots,
			Certificates: []tls.Certificate{pki.wrongEKUClient},
			ServerName: "",
		},
	}
	if _, err := dialer.Dial("tcp", listener.Addr().String()); err == nil {
		t.Fatal("server accepted a client certificate without clientAuth EKU")
	}
	<-serverResult
}

func TestInitialNATSConnectionFailureReturnsToAgentScheduler(t *testing.T) {
	pki := makeTestPKI(t)
	started := time.Now()
	_, err := Connect(Config{
		URL: "wss://127.0.0.1:1",
		ExpectedServerURI: "spiffe://euryphos/deployment-01/nats-01/nats",
		TrustedRootsPEM: pki.rootPEM,
		ClientCertificatePEM: pki.clientPEM,
		ClientPrivateKeyPEM: pki.clientKeyPEM,
		HandshakeTimeout: 250 * time.Millisecond,
		ReconnectDelay: func(int) time.Duration { return time.Second },
	})
	if err == nil { t.Fatal("initial connection to unavailable broker unexpectedly succeeded") }
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("initial connection did not return promptly to the Agent scheduler: %s", elapsed)
	}
}

func TestConfigRequiresWSS443AndRandomizedReconnectPolicy(t *testing.T) {
	pki := makeTestPKI(t)
	valid := Config{
		URL: "wss://127.0.0.1",
		ExpectedServerURI: "spiffe://euryphos/deployment-01/nats-01/nats",
		TrustedRootsPEM: pki.rootPEM,
		ClientCertificatePEM: pki.clientPEM,
		ClientPrivateKeyPEM: pki.clientKeyPEM,
		ReconnectDelay: func(int) time.Duration { return time.Second },
	}
	if err := validateConfig(valid); err != nil { t.Fatalf("valid WSS config rejected: %v", err) }
	dnsEndpoint := valid
	dnsEndpoint.URL = "wss://broker.example"
	if err := validateConfig(dnsEndpoint); err != nil { t.Fatalf("DNS discovery host without DNS-name verification was rejected: %v", err) }
	for _, endpoint := range []string{
		"ws://127.0.0.1", "http://127.0.0.1", "wss://127.0.0.1:4222",
		"wss://user:password@127.0.0.1", "wss://127.0.0.1/path",
	} {
		cfg := valid
		cfg.URL = endpoint
		if err := validateConfig(cfg); err == nil { t.Errorf("unsafe endpoint accepted: %s", endpoint) }
	}
	cfg := valid
	cfg.ExpectedServerURI = "urn:euryphos:service:nats"
	if err := validateConfig(cfg); err == nil { t.Fatal("non-spiffe NATS server identity was accepted") }
	cfg = valid
	cfg.ReconnectDelay = nil
	if err := validateConfig(cfg); err == nil { t.Fatal("missing randomized reconnect policy was accepted") }
}


func TestTLSClientRejectsWrongEKUExpiredAndNotYetValidServerCertificates(t *testing.T) {
	pki := makeTestPKI(t)
	tests := []struct {
		name string
		certificate tls.Certificate
	}{
		{"wrong EKU", pki.wrongEKUServer},
		{"expired", pki.expiredServer},
		{"not yet valid", pki.futureServer},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			listener, serverResult := startMutualTLSServerWithCertificate(t, pki, test.certificate)
			defer listener.Close()
			dialer := &tlsDialer{
				dialer: &net.Dialer{Timeout: 3*time.Second},
				handshakeTimeout: 3*time.Second,
				config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pki.roots, Certificates: []tls.Certificate{pki.client}, ServerName: ""},
			}
			if _, err := dialer.Dial("tcp", listener.Addr().String()); err == nil {
				t.Fatalf("server certificate with %s validity/purpose was accepted", test.name)
			}
			<-serverResult
		})
	}
}

func TestTLSHandshakeHasAnEnforcedDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer listener.Close()
	accepted := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil { return }
		close(accepted)
		defer conn.Close()
		time.Sleep(500 * time.Millisecond)
	}()
	dialer := &tlsDialer{
		dialer: &net.Dialer{Timeout: time.Second},
		config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()},
		handshakeTimeout: 75 * time.Millisecond,
	}
	started := time.Now()
	if _, err := dialer.Dial("tcp", listener.Addr().String()); err == nil {
		t.Fatal("TLS handshake without a peer response unexpectedly succeeded")
	}
	if elapsed := time.Since(started); elapsed > 400*time.Millisecond {
		t.Fatalf("TLS handshake deadline was not enforced: %s", elapsed)
	}
	<-accepted
}

func TestNATSWebSocketMutualTLSIntegration(t *testing.T) {
	binary := os.Getenv("NATS_SERVER_BIN")
	if binary == "" {
		var err error
		binary, err = exec.LookPath("nats-server")
		if err != nil { t.Skip("nats-server is not installed; CI installs the pinned integration binary") }
	}
	pki := makeTestPKI(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil { t.Fatal(err) }
		return path
	}
	serverCertPath := write("server.crt", pki.serverPEM)
	serverKeyPath := write("server.key", pki.serverKeyPEM)
	rootPath := write("root.crt", pki.rootPEM)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	configPath := write("nats.conf", []byte(fmt.Sprintf(`port: -1
websocket {
  host: "127.0.0.1"
  port: %d
  tls {
    cert_file: %s
    key_file: %s
    ca_file: %s
    verify_and_map: true
  }
}
authorization {
  users: [
    {
      user: "urn:euryphos:device:test"
      permissions: {
        publish: { allow: ["euryphos.v1.health.probe"] }
        subscribe: { allow: ["euryphos.v1.health.probe"] }
      }
    }
  ]
}
`, port, strconv.Quote(serverCertPath), strconv.Quote(serverKeyPath), strconv.Quote(rootPath))))
	logPath := filepath.Join(dir, "nats-server.log")
	logFile, err := os.Create(logPath)
	if err != nil { t.Fatal(err) }
	command := exec.Command(binary, "-c", configPath)
	command.Stdout, command.Stderr = logFile, logFile
	if err := command.Start(); err != nil { _ = logFile.Close(); t.Fatalf("start NATS server: %v", err) }
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	t.Cleanup(func() {
		if command.Process != nil { _ = command.Process.Kill() }
		select { case <-done: case <-time.After(2*time.Second): }
		_ = logFile.Close()
	})
	deadline := time.Now().Add(8 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 100*time.Millisecond)
		if dialErr == nil { _ = conn.Close(); break }
		select {
		case processErr := <-done:
			_ = logFile.Sync()
			output, _ := os.ReadFile(logPath)
			t.Fatalf("NATS server exited before WSS listener became ready: %v\n%s", processErr, output)
		default:
		}
		if time.Now().After(deadline) {
			_ = logFile.Sync()
			output, _ := os.ReadFile(logPath)
			t.Fatalf("NATS WSS listener did not start: %s", output)
		}
		time.Sleep(25 * time.Millisecond)
	}
	brokerErrors := make(chan error, 1)
	transport, err := connect(Config{
		URL: fmt.Sprintf("wss://127.0.0.1:%d", port),
		ExpectedServerURI: "spiffe://euryphos/deployment-01/nats-01/nats",
		TrustedRootsPEM: pki.rootPEM,
		ClientCertificatePEM: pki.clientPEM,
		ClientPrivateKeyPEM: pki.clientKeyPEM,
		HandshakeTimeout: 3 * time.Second,
		ReconnectDelay: func(int) time.Duration { return 250 * time.Millisecond },
		OnError: func(err error) { select { case brokerErrors <- err: default: } },
	}, true)
	if err != nil {
		_ = logFile.Sync()
		output, _ := os.ReadFile(logPath)
		t.Fatalf("connect to real NATS WSS listener with device mTLS: %v\n%s", err, output)
	}
	defer transport.Close()
	if !transport.Connected() { t.Fatal("NATS WSS transport did not remain connected") }
	received := make(chan []byte, 1)
	if _, err := transport.Subscribe(HealthProbeSubject, func(message *nats.Msg) {
		select { case received <- append([]byte(nil), message.Data...): default: }
	}); err != nil { t.Fatal(err) }
	if err := transport.FlushTimeout(3 * time.Second); err != nil { t.Fatalf("flush health subscription: %v", err) }
	payload := []byte("device-mtls-wss-round-trip")
	if err := transport.Publish(HealthProbeSubject, payload); err != nil { t.Fatalf("publish health probe: %v", err) }
	if err := transport.FlushTimeout(3 * time.Second); err != nil { t.Fatalf("flush health probe: %v", err) }
	select {
	case got := <-received:
		if string(got) != string(payload) { t.Fatalf("health probe payload=%q, want %q", got, payload) }
	case <-time.After(3 * time.Second):
		t.Fatal("NATS WSS health probe did not round-trip")
	}
	if err := transport.Publish("euryphos.v1.devices.other.commands", []byte("unauthorized")); err != nil {
		t.Fatalf("queue forbidden cross-device publish: %v", err)
	}
	_ = transport.FlushTimeout(3 * time.Second)
	select {
	case brokerErr := <-brokerErrors:
		if !strings.Contains(strings.ToLower(brokerErr.Error()), "permission") {
			t.Fatalf("unexpected NATS authorization error: %v", brokerErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("NATS broker did not enforce the device-scoped publish ACL")
	}
}
