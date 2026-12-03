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
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

type testPKI struct {
	roots *x509.CertPool
	server tls.Certificate
	client tls.Certificate
	serverPEM []byte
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

	makeLeaf := func(serial int64, commonName, uri string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil { t.Fatal(err) }
		parsedURI, err := url.Parse(uri)
		if err != nil { t.Fatal(err) }
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject: pkix.Name{CommonName: commonName},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12*time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{usage},
			URIs: []*url.URL{parsedURI},
			BasicConstraintsValid: true,
		}
		if usage == x509.ExtKeyUsageServerAuth {
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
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
	server, serverPEM, _ := makeLeaf(2, "NATS server", "spiffe://euryphos/deployment-01/nats-01/nats", x509.ExtKeyUsageServerAuth)
	client, clientPEM, clientKeyPEM := makeLeaf(3, "Euryphos device", "urn:euryphos:device:test", x509.ExtKeyUsageClientAuth)
	return testPKI{roots:roots, server:server, client:client, serverPEM:serverPEM, clientPEM:clientPEM, clientKeyPEM:clientKeyPEM, rootPEM:rootPEM}
}

func startMutualTLSServer(t *testing.T, pki testPKI) (net.Listener, <-chan error) {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	server := tls.NewListener(raw, &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.server},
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

func TestTLSClientVerifiesIPAndServiceIdentityWithoutDNSName(t *testing.T) {
	pki := makeTestPKI(t)
	listener, serverResult := startMutualTLSServer(t, pki)
	defer listener.Close()
	dialer := &tlsDialer{
		dialer: &net.Dialer{Timeout: 3*time.Second},
		config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs: pki.roots,
			Certificates: []tls.Certificate{pki.client},
			ServerName: "127.0.0.1",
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
	if len(state.PeerCertificates[0].DNSNames) != 0 { t.Fatal("test server certificate unexpectedly has DNS SANs") }
	if len(state.PeerCertificates[0].IPAddresses) != 1 || !state.PeerCertificates[0].IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatal("test server certificate is missing the dedicated IP SAN")
	}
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
		config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs: x509.NewCertPool(),
			Certificates: []tls.Certificate{pki.client},
			ServerName: "127.0.0.1",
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
		config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pki.roots, ServerName: "127.0.0.1"},
	}
	if _, err := dialer.Dial("tcp", listener.Addr().String()); err == nil {
		t.Fatal("server requiring a client certificate accepted an anonymous client")
	}
	<-serverResult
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
	for _, endpoint := range []string{
		"ws://127.0.0.1", "http://127.0.0.1", "wss://127.0.0.1:4222",
		"wss://user:password@127.0.0.1", "wss://127.0.0.1/path", "wss://broker.example",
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
