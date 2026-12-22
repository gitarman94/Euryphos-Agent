package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Reusable authority support is independent of the transitional HTTP fixture.
func TestAgentNATSTLSFailsClosedForInvalidCRL(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device mTLS identity is Linux-only")
	}
	authority := newAgentServerCRLTestAuthority(t)
	dir := makeSecureIdentityTestDir(t)
	caPath, crlPath := filepath.Join(dir, "broker-ca.pem"), filepath.Join(dir, "server-crl.pem")
	if err := os.WriteFile(caPath, authority.rootPEM, 0600); err != nil {
		t.Fatal(err)
	}
	valid := authority.makeCRL(t, 1, false)
	if err := writeProtectedIdentityFileExclusive(crlPath, valid, maxEndpointDeviceServerCRLBytes); err != nil {
		t.Fatal(err)
	}
	config := AgentNATSConfig{
		URL: "wss://127.0.0.1:443", ServerName: "127.0.0.1", CAFile: caPath,
		DeploymentID: "deployment-01", BrokerIdentities: []string{"spiffe://euryphos/deployment-01/broker-01/nats"},
		DeviceID: testNATSDeviceID, DevicePrivateKeyFile: filepath.Join(dir, "device-key.pem"),
		DeviceCertificateFile: filepath.Join(dir, "device-cert.pem"), CRLFile: crlPath, UseDeviceCertificate: true,
	}
	tlsConfig, err := newAgentNATSTLSConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	// The device-key callback is tested elsewhere. This test exercises the
	// production broker verifier with a standard-verified broker chain.
	state := tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{authority.serverLeaf, authority.issuer},
		VerifiedChains:   [][]*x509.Certificate{{authority.serverLeaf, authority.issuer, authority.rootCertificate()}},
	}
	if err := tlsConfig.VerifyConnection(state); err != nil {
		t.Fatalf("valid broker rejected: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	futureDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(2), ThisUpdate: now.Add(10 * time.Minute), NextUpdate: now.Add(24 * time.Hour),
	}, authority.issuer, authority.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(valid)
	der := append([]byte(nil), block.Bytes...)
	der[len(der)-1] ^= 1
	invalid, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("signature fixture must remain parseable: %v", err)
	}
	if err := invalid.CheckSignatureFrom(authority.issuer); err == nil {
		t.Fatal("signature fixture retained a valid signature")
	}
	other := newAgentServerCRLTestAuthority(t)
	for _, tc := range []struct {
		name string
		crl  []byte
	}{
		{"missing", nil}, {"future dated", pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: futureDER})},
		{"invalid signature", pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})},
		{"wrong issuer", other.makeCRL(t, 3, false)}, {"revoked", authority.makeCRL(t, 4, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.crl == nil {
				if err := os.Remove(crlPath); err != nil {
					t.Fatal(err)
				}
			} else if err := atomicReplaceEndpointDeviceServerCRL(crlPath, tc.crl); err != nil {
				t.Fatal(err)
			}
			if err := tlsConfig.VerifyConnection(state); err == nil {
				t.Fatalf("Agent broker handshake accepted %s CRL", tc.name)
			}
			if err := atomicReplaceEndpointDeviceServerCRL(crlPath, valid); err != nil {
				t.Fatal(err)
			}
			if err := tlsConfig.VerifyConnection(state); err != nil {
				t.Fatalf("valid CRL restoration rejected: %v", err)
			}
		})
	}
}

type agentServerCRLTestAuthority struct {
	rootPEM    []byte
	issuerPEM  []byte
	issuer     *x509.Certificate
	issuerKey  *ecdsa.PrivateKey
	serverPair tls.Certificate
	serverLeaf *x509.Certificate
}

func newAgentServerCRLTestAuthority(t *testing.T) *agentServerCRLTestAuthority {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Euryphos Test Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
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
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Euryphos Online Issuing Intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(36 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{5, 6, 7, 8},
		AuthorityKeyId:        root.SubjectKeyId,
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
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "agent.example.test"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(12 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		URIs:                  []*url.URL{brokerURI},
		AuthorityKeyId:        issuer.SubjectKeyId,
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
		rootPEM:    rootPEM,
		issuerPEM:  issuerPEM,
		issuer:     issuer,
		issuerKey:  issuerKey,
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
			SerialNumber:   new(big.Int).Set(a.serverLeaf.SerialNumber),
			RevocationTime: now.Add(-time.Minute),
			ReasonCode:     1,
		})
	}
	template := &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                now.Add(-time.Minute),
		NextUpdate:                now.Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, a.issuer, a.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}
