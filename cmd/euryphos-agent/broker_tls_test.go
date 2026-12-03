package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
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
