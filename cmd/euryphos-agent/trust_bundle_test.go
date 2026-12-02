package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	certificate *x509.Certificate
	privateKey  *rsa.PrivateKey
	der         []byte
	pem         []byte
}

func newTestCA(t *testing.T, commonName string) testCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{
		certificate: certificate,
		privateKey:  key,
		der:         der,
		pem:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func newTestTLSServer(t *testing.T, ca testCA, dnsNames []string, ipAddresses []net.IP) *httptest.Server {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2002),
		Subject:      pkix.Name{CommonName: "Euryphos test endpoint"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(12 * time.Hour),
		DNSNames:     dnsNames,
		IPAddresses: ipAddresses,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.certificate, &key.PublicKey, ca.privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pair := tls.Certificate{
		Certificate: [][]byte{der, ca.der},
		PrivateKey:  key,
		Leaf:        certificate,
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "ok")
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pair},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func writeCABundle(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server-roots.pem")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadServerCAPoolAcceptsSelfSignedServerLeafPin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil { t.Fatal(err) }
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(4004),
		Subject: pkix.Name{CommonName: "Euryphos self-signed test endpoint"},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(12*time.Hour),
		DNSNames: []string{"euryphos.example.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA: false,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil { t.Fatal(err) }
	pinnedPEM := pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der})
	path := writeCABundle(t, pinnedPEM)
	if _, err := loadServerCAPool(path); err != nil {
		t.Fatalf("explicit self-signed ServerAuth leaf pin was rejected: %v", err)
	}
	pair := tls.Certificate{Certificate:[][]byte{der},PrivateKey:key}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,_ *http.Request){w.WriteHeader(http.StatusOK)}))
	server.TLS = &tls.Config{MinVersion:tls.VersionTLS12,Certificates:[]tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	client, err := newHTTPClientWithCAFile(path)
	if err != nil { t.Fatal(err) }
	response, err := client.Get(server.URL)
	if err != nil { t.Fatalf("pinned self-signed HTTPS request failed: %v",err) }
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK { t.Fatalf("HTTP status=%d, want 200",response.StatusCode) }

	// Trusting this certificate must not disable hostname verification.
	pool, err := loadServerCAPool(path)
	if err != nil { t.Fatal(err) }
	rawConn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 5*time.Second)
	if err != nil { t.Fatal(err) }
	_ = rawConn.SetDeadline(time.Now().Add(5*time.Second))
	tlsConn := tls.Client(rawConn, &tls.Config{MinVersion:tls.VersionTLS12,RootCAs:pool,ServerName:"localhost"})
	if err := tlsConn.Handshake(); err == nil {
		t.Fatal("self-signed pin unexpectedly bypassed hostname verification")
	}
	_ = tlsConn.Close()
}

func TestLoadServerCAPoolAcceptsValidCA(t *testing.T) {
	ca := newTestCA(t, "Euryphos Test Root")
	pool, err := loadServerCAPool(writeCABundle(t, ca.pem))
	if err != nil {
		t.Fatalf("loadServerCAPool() returned error: %v", err)
	}
	if pool == nil {
		t.Fatal("loadServerCAPool() returned a nil trust pool")
	}
}

func TestLoadServerCAPoolRejectsInvalidBundles(t *testing.T) {
	ca := newTestCA(t, "Euryphos Test Root")
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3003),
		Subject:      pkix.Name{CommonName: "not-a-ca"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(12 * time.Hour),
		DNSNames:     []string{"euryphos.example.test"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca.certificate, &leafKey.PublicKey, ca.privateKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	tooLarge := make([]byte, maxServerCABundleBytes+1)
	for i := range tooLarge {
		tooLarge[i] = 'x'
	}

	tests := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "malformed PEM", data: []byte("-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n")},
		{name: "non-PEM data", data: []byte("not a certificate")},
		{name: "trailing non-PEM data", data: append(append([]byte{}, ca.pem...), []byte("unexpected trailing data")...)},
		{name: "private key block", data: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a key")})},
		{name: "leaf certificate is not a CA", data: leafPEM},
		{name: "oversized", data: tooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := loadServerCAPool(writeCABundle(t, tt.data)); err == nil {
				t.Fatal("loadServerCAPool() unexpectedly accepted invalid input")
			}
		})
	}
}

func TestLoadServerCAPoolRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires Windows developer-mode or elevated privileges")
	}
	ca := newTestCA(t, "Euryphos Test Root")
	target := writeCABundle(t, ca.pem)
	link := filepath.Join(t.TempDir(), "linked-roots.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := loadServerCAPool(link); err == nil {
		t.Fatal("loadServerCAPool() unexpectedly followed a symlink")
	}
}

func TestLoadServerCAPoolRejectsWritableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not authoritative on Windows")
	}
	ca := newTestCA(t, "Euryphos Test Root")
	path := writeCABundle(t, ca.pem)
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadServerCAPool(path); err == nil {
		t.Fatal("loadServerCAPool() unexpectedly accepted a group/world-writable file")
	}
}

func TestCustomCATrustAcceptsTrustedServerAndChecksHostname(t *testing.T) {
	ca := newTestCA(t, "Euryphos Enterprise Root")
	bundle := writeCABundle(t, ca.pem)

	trusted := newTestTLSServer(t, ca, nil, []net.IP{net.ParseIP("127.0.0.1")})
	client, err := newHTTPClientWithCAFile(bundle)
	if err != nil {
		t.Fatalf("newHTTPClientWithCAFile() returned error: %v", err)
	}
	response, err := client.Get(trusted.URL)
	if err != nil {
		t.Fatalf("custom CA should trust the correctly named endpoint: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", response.StatusCode)
	}

	wrongName := newTestTLSServer(t, ca, []string{"server.example.test"}, nil)
	wrongNameResponse, err := client.Get(wrongName.URL)
	if err == nil {
		if wrongNameResponse != nil {
			_ = wrongNameResponse.Body.Close()
		}
		t.Fatal("custom CA trust must not bypass TLS hostname verification")
	}
}

func TestCustomCATrustRejectsUntrustedIssuer(t *testing.T) {
	trustedCA := newTestCA(t, "Trusted Test Root")
	otherCA := newTestCA(t, "Different Test Root")
	server := newTestTLSServer(t, otherCA, nil, []net.IP{net.ParseIP("127.0.0.1")})
	client, err := newHTTPClientWithCAFile(writeCABundle(t, trustedCA.pem))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Get(server.URL)
	if err == nil {
		if response != nil {
			_ = response.Body.Close()
		}
		t.Fatal("custom CA trust unexpectedly accepted an endpoint issued by another CA")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "certificate") {
		t.Fatalf("expected a certificate validation error, got %v", err)
	}
}
