package main

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"crypto/tls"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func brokerCertificateFixture(t *testing.T, uri string, eku []x509.ExtKeyUsage, notBefore, notAfter time.Time) (*x509.Certificate, *x509.CertPool) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Euryphos test root"},
		NotBefore: notBefore.Add(-time.Hour), NotAfter: notAfter.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil { t.Fatal(err) }
	root, err := x509.ParseCertificate(rootDER)
	if err != nil { t.Fatal(err) }
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	parsedURI, err := url.Parse(uri)
	if err != nil { t.Fatal(err) }
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Euryphos nats"},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: eku, URIs: []*url.URL{parsedURI}, BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, &leafKey.PublicKey, rootKey)
	if err != nil { t.Fatal(err) }
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil { t.Fatal(err) }
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return leaf, roots
}

func TestVerifyBrokerServerCertificateUsesSPIFFEWithoutDNSName(t *testing.T) {
	now := time.Now().UTC()
	uri := "spiffe://euryphos/deployment-01/node-01/nats"
	leaf, roots := brokerCertificateFixture(t, uri, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := verifyBrokerServerCertificate([]*x509.Certificate{leaf}, roots, []string{uri}, now); err != nil {
		t.Fatalf("valid URI-identified broker certificate rejected: %v", err)
	}
}

func TestVerifyBrokerServerCertificateRejectsInvalidIdentityAndTrust(t *testing.T) {
	now := time.Now().UTC()
	uri := "spiffe://euryphos/deployment-01/node-01/nats"
	otherURI := "spiffe://euryphos/deployment-01/node-02/nats"
	leaf, roots := brokerCertificateFixture(t, uri, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Minute), now.Add(time.Hour))
	otherLeaf, otherRoots := brokerCertificateFixture(t, otherURI, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Minute), now.Add(time.Hour))
	expiredLeaf, _ := brokerCertificateFixture(t, uri, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-2*time.Hour), now.Add(-time.Hour))
	wrongEKULeaf, _ := brokerCertificateFixture(t, uri, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-time.Minute), now.Add(time.Hour))
	cases := []struct{name string; cert *x509.Certificate; pool *x509.CertPool; identity []string}{
		{"wrong SPIFFE URI", otherLeaf, otherRoots, []string{uri}},
		{"untrusted issuer", leaf, otherRoots, []string{uri}},
		{"expired certificate", expiredLeaf, roots, []string{uri}},
		{"wrong EKU", wrongEKULeaf, roots, []string{uri}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyBrokerServerCertificate([]*x509.Certificate{tc.cert}, tc.pool, tc.identity, now); err == nil {
				t.Fatal("invalid broker certificate was accepted")
			}
		})
	}
}

func TestValidateBrokerSPIFFEURIRejectsAmbiguousIdentities(t *testing.T) {
	for _, value := range []string{
		"", "https://euryphos/deployment-01/node-01/nats",
		"spiffe://euryphos/deployment-01/node-01/agent",
		"spiffe://other/deployment-01/node-01/nats",
		"spiffe://euryphos/deployment-01/node-01/nats?x=1",
		"spiffe://euryphos/deployment-01/node-01/nats/extra",
	} {
		if err := validateBrokerSPIFFEURI(value); err == nil {
			t.Errorf("invalid broker identity %q was accepted", value)
		}
	}
}

func TestValidateBrokerSNIServerName(t *testing.T) {
	for _, name := range []string{"nats.example.test", "nats-01.eu.example.test", "a1.example.test"} {
		if err := validateBrokerSNIName(name); err != nil {
			t.Errorf("valid SNI hostname %q rejected: %v", name, err)
		}
	}
	invalid := []string{"", "127.0.0.1", "NATS.example.test", "nats", ".example.test",
		"nats..example.test", "-nats.example.test", "nats-.example.test",
		"nats_example.test", "nats.example.test."}
	for _, name := range invalid {
		if err := validateBrokerSNIName(name); err == nil {
			t.Errorf("invalid SNI hostname %q was accepted", name)
		}
	}
	if err := validateBrokerSNIName(strings.Repeat("a", 64) + ".example.test"); err == nil {
		t.Fatal("SNI hostname with an overlong DNS label was accepted")
	}
}

func TestVerifyBrokerServerCertificateAllowsOnlyProvisionedClusterNodes(t *testing.T) {
	now := time.Now().UTC()
	nodeOne := "spiffe://euryphos/deployment-01/node-01/nats"
	nodeTwo := "spiffe://euryphos/deployment-01/node-02/nats"
	leaf, roots := brokerCertificateFixture(t, nodeTwo, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := verifyBrokerServerCertificate([]*x509.Certificate{leaf}, roots, []string{nodeOne, nodeTwo}, now); err != nil {
		t.Fatalf("provisioned cluster node identity rejected: %v", err)
	}
	if err := verifyBrokerServerCertificate([]*x509.Certificate{leaf}, roots, []string{nodeOne}, now); err == nil {
		t.Fatal("unprovisioned cluster node identity was accepted")
	}
}

func TestValidateBrokerSPIFFEURIAllowlist(t *testing.T) {
	valid := "spiffe://euryphos/deployment-01/node-01/nats"
	for _, values := range [][]string{nil, {}, {valid, valid}, {valid, "https://euryphos/deployment-01/node-02/nats"}} {
		if err := validateBrokerSPIFFEURIs(values); err == nil {
			t.Errorf("invalid broker SPIFFE allowlist %q was accepted", values)
		}
	}
	if err := validateBrokerSPIFFEURIs([]string{valid, "spiffe://euryphos/deployment-01/node-02/nats"}); err != nil {
		t.Fatalf("valid explicit broker SPIFFE allowlist rejected: %v", err)
	}
}


func brokerTLSHandshakeFixture(t *testing.T, uri string) ([]byte, tls.Certificate, []byte, []byte, *x509.CertPool) {
	t.Helper()
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject: pkix.Name{CommonName: "Euryphos broker test root"},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour),
		IsCA: true,
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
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
	roots := x509.NewCertPool()
	roots.AddCert(root)

	makePair := func(serial int64, commonName, certURI string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject: pkix.Name{CommonName: commonName},
			NotBefore: now.Add(-time.Minute),
			NotAfter: now.Add(12 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{usage},
			BasicConstraintsValid: true,
		}
		if certURI != "" {
			parsedURI, err := url.Parse(certURI)
			if err != nil {
				t.Fatal(err)
			}
			template.URIs = []*url.URL{parsedURI}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, root, &key.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		pair, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair, certificatePEM, privateKeyPEM
	}

	serverPair, _, _ := makePair(102, "Euryphos NATS broker", uri, x509.ExtKeyUsageServerAuth)
	_, clientCertificatePEM, clientPrivateKeyPEM := makePair(103, "Euryphos device", "", x509.ExtKeyUsageClientAuth)
	return rootPEM, serverPair, clientCertificatePEM, clientPrivateKeyPEM, roots
}

func TestNewBrokerTLSConfigVerifiesSPIFFEDuringRealTLSHandshake(t *testing.T) {
	const brokerURI = "spiffe://euryphos/deployment-01/node-01/nats"
	rootPEM, serverCertificate, clientCertificatePEM, clientPrivateKeyPEM, roots := brokerTLSHandshakeFixture(t, brokerURI)

	runHandshake := func(expectedURIs []string) error {
		t.Helper()
		rawListener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := tls.NewListener(rawListener, &tls.Config{
			MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{serverCertificate},
			ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: roots,
		})
		defer server.Close()
		serverResult := make(chan error, 1)
		go func() {
			connection, acceptErr := server.Accept()
			if acceptErr != nil {
				serverResult <- acceptErr
				return
			}
			defer connection.Close()
			tlsConnection := connection.(*tls.Conn)
			handshakeErr := tlsConnection.Handshake()
			if handshakeErr == nil {
				state := tlsConnection.ConnectionState()
				if state.ServerName != "nats.example.test" {
					handshakeErr = fmt.Errorf("server did not receive routing-only SNI: %q", state.ServerName)
				} else if len(state.PeerCertificates) == 0 {
					handshakeErr = errors.New("server did not receive the Agent client certificate")
				} else if len(state.PeerCertificates[0].ExtKeyUsage) != 1 ||
					state.PeerCertificates[0].ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
					handshakeErr = errors.New("server received an unexpected Agent certificate purpose")
				}
			}
			serverResult <- handshakeErr
		}()

		clientConfig, err := newBrokerTLSConfig(rootPEM, expectedURIs, "nats.example.test", clientCertificatePEM, clientPrivateKeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		if !clientConfig.InsecureSkipVerify || clientConfig.VerifyConnection == nil {
			t.Fatal("custom TLS mode must always include the mandatory broker verifier")
		}
		clientConnection, dialErr := tls.DialWithDialer(
			&net.Dialer{Timeout: 3 * time.Second},
			"tcp",
			rawListener.Addr().String(),
			clientConfig,
		)
		if dialErr == nil {
			state := clientConnection.ConnectionState()
			if len(state.PeerCertificates) == 0 {
				_ = clientConnection.Close()
				t.Fatal("Agent did not receive the broker certificate")
			}
			if len(state.PeerCertificates[0].DNSNames) != 0 || len(state.PeerCertificates[0].IPAddresses) != 0 {
				_ = clientConnection.Close()
				t.Fatal("test broker certificate unexpectedly contains DNS or IP SANs")
			}
			_ = clientConnection.Close()
		}
		serverErr := <-serverResult
		if dialErr != nil {
			return dialErr
		}
		return serverErr
	}

	if err := runHandshake([]string{brokerURI}); err != nil {
		t.Fatalf("valid SPIFFE broker certificate failed a real TLS/mTLS handshake: %v", err)
	}
	if err := runHandshake([]string{"spiffe://euryphos/deployment-01/node-02/nats"}); err == nil {
		t.Fatal("TLS handshake accepted a broker URI outside the provisioned identity allowlist")
	}
}

func TestValidateBrokerSPIFFEURIAllowlistRejectsCrossDeploymentTrust(t *testing.T) {
	values := []string{
		"spiffe://euryphos/deployment-01/node-01/nats",
		"spiffe://euryphos/deployment-02/node-02/nats",
	}
	if err := validateBrokerSPIFFEURIs(values); err == nil {
		t.Fatal("broker allowlist spanning multiple deployments was accepted")
	}
}

func TestNewBrokerTLSConfigCopiesExpectedBrokerIdentityAllowlist(t *testing.T) {
	const brokerURI = "spiffe://euryphos/deployment-01/node-01/nats"
	rootPEM, serverCertificate, clientCertificatePEM, clientPrivateKeyPEM, _ := brokerTLSHandshakeFixture(t, brokerURI)
	expected := []string{brokerURI}
	config, err := newBrokerTLSConfig(rootPEM, expected, "nats.example.test", clientCertificatePEM, clientPrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := x509.ParseCertificate(serverCertificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	expected[0] = "spiffe://euryphos/deployment-01/node-02/nats"
	if err := config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}); err != nil {
		t.Fatalf("caller mutation changed the captured broker trust allowlist: %v", err)
	}
}


func TestValidateBrokerSPIFFEURIRejectsEmptyQueryAndFragmentDelimiters(t *testing.T) {
	for _, uri := range []string{
		"spiffe://euryphos/deployment-01/node-01/nats?",
		"spiffe://euryphos/deployment-01/node-01/nats#",
	} {
		if err := validateBrokerSPIFFEURI(uri); err == nil {
			t.Errorf("noncanonical SPIFFE URI was accepted: %q", uri)
		}
	}
}

func TestParseBrokerTrustRootsRejectsDataOutsidePEMBlocks(t *testing.T) {
	const brokerURI = "spiffe://euryphos/deployment-01/node-01/nats"
	rootPEM, _, _, _, _ := brokerTLSHandshakeFixture(t, brokerURI)
	if _, err := parseBrokerTrustRoots(rootPEM); err != nil {
		t.Fatalf("valid broker CA bundle rejected: %v", err)
	}
	withLeadingGarbage := append([]byte("unexpected text\n"), rootPEM...)
	if _, err := parseBrokerTrustRoots(withLeadingGarbage); err == nil {
		t.Fatal("broker trust bundle accepted non-PEM data before its first certificate")
	}
	withTrailingGarbage := append(append([]byte(nil), rootPEM...), []byte("\nunexpected text")...)
	if _, err := parseBrokerTrustRoots(withTrailingGarbage); err == nil {
		t.Fatal("broker trust bundle accepted non-PEM data after its last certificate")
	}
}


func TestBrokerVerifierTrustRootsCannotBeExpandedThroughReturnedTLSConfig(t *testing.T) {
	const brokerURI = "spiffe://euryphos/deployment-01/node-01/nats"
	rootPEM, _, clientCertificatePEM, clientPrivateKeyPEM, trustedRoots := brokerTLSHandshakeFixture(t, brokerURI)
	otherRootPEM, otherServerCertificate, _, _, _ := brokerTLSHandshakeFixture(t, brokerURI)
	rootBlock, _ := pem.Decode(otherRootPEM)
	if rootBlock == nil {
		t.Fatal("second test root PEM is invalid")
	}
	otherRoot, err := x509.ParseCertificate(rootBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	clientConfig, err := newBrokerTLSConfig(rootPEM, []string{brokerURI}, "nats.example.test", clientCertificatePEM, clientPrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	// RootCAs is exported on tls.Config. Mutating it must not mutate the
	// private root pool captured by VerifyConnection.
	clientConfig.RootCAs.AddCert(otherRoot)

	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := tls.NewListener(rawListener, &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{otherServerCertificate},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: trustedRoots,
	})
	defer server.Close()
	serverResult := make(chan error, 1)
	go func() {
		connection, acceptErr := server.Accept()
		if acceptErr != nil {
			serverResult <- acceptErr
			return
		}
		defer connection.Close()
		serverResult <- connection.(*tls.Conn).Handshake()
	}()

	connection, dialErr := tls.DialWithDialer(
		&net.Dialer{Timeout: 3 * time.Second},
		"tcp",
		rawListener.Addr().String(),
		clientConfig,
	)
	if connection != nil {
		_ = connection.Close()
	}
	_ = <-serverResult
	if dialErr == nil {
		t.Fatal("mutating tls.Config.RootCAs expanded the broker verifier's private trust roots")
	}
	if !strings.Contains(dialErr.Error(), "broker certificate chain or validity verification failed") {
		t.Fatalf("handshake failed for an unexpected reason instead of private-root verification: %v", dialErr)
	}
}
