package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func endpointCertificateTestChain(t *testing.T, deviceID string, privateKeyPEM []byte, now time.Time, mutate func(*x509.Certificate)) []byte {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Euryphos Test Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48*time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil { t.Fatal(err) }
	root, err := x509.ParseCertificate(rootDER)
	if err != nil { t.Fatal(err) }
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Euryphos Online Issuing Intermediate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24*time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, AuthorityKeyId: root.SubjectKeyId,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, root, &issuerKey.PublicKey, rootKey)
	if err != nil { t.Fatal(err) }
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil { t.Fatal(err) }
	privateKey, err := parseEndpointPrivateKey(privateKeyPEM)
	if err != nil { t.Fatal(err) }
	uri, err := url.Parse("urn:euryphos:device:" + deviceID)
	if err != nil { t.Fatal(err) }
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: deviceCSRCommonName},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(12*time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri},
		AuthorityKeyId: issuer.SubjectKeyId,
	}
	if mutate != nil { mutate(leafTemplate) }
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, issuer, &privateKey.PublicKey, issuerKey)
	if err != nil { t.Fatal(err) }
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})...)
}

func TestValidateEndpointDeviceCertificateBindsPrivateKeyAndIdentity(t *testing.T) {
	now := time.Now().UTC()
	deviceID := "device_abc123"
	privateKeyPEM, _, err := generateEndpointDeviceCSR(deviceID)
	if err != nil { t.Fatal(err) }
	chain := endpointCertificateTestChain(t, deviceID, privateKeyPEM, now, nil)
	if err := validateEndpointDeviceCertificate(deviceID, privateKeyPEM, chain, now); err != nil {
		t.Fatalf("valid endpoint certificate rejected: %v", err)
	}
	if err := validateEndpointDeviceCertificate("different-device", privateKeyPEM, chain, now); err == nil {
		t.Fatal("certificate for a different device was accepted")
	}
	otherKey, _, err := generateEndpointDeviceCSR(deviceID)
	if err != nil { t.Fatal(err) }
	if err := validateEndpointDeviceCertificate(deviceID, otherKey, chain, now); err == nil {
		t.Fatal("certificate paired with another private key was accepted")
	}
	extraSAN := endpointCertificateTestChain(t, deviceID, privateKeyPEM, now, func(cert *x509.Certificate) {
		cert.DNSNames = []string{"unexpected.example"}
	})
	if err := validateEndpointDeviceCertificate(deviceID, privateKeyPEM, extraSAN, now); err == nil {
		t.Fatal("certificate with an extra DNS SAN was accepted")
	}
	expired := endpointCertificateTestChain(t, deviceID, privateKeyPEM, now, func(cert *x509.Certificate) {
		cert.NotBefore = now.Add(-48*time.Hour)
		cert.NotAfter = now.Add(-time.Hour)
	})
	if err := validateEndpointDeviceCertificate(deviceID, privateKeyPEM, expired, now); err == nil {
		t.Fatal("expired endpoint certificate was accepted")
	}
}

func TestEnsureEndpointDeviceCertificateRequestsAndStoresOnce(t *testing.T) {
	if runtime.GOOS != "linux" { t.Skip("file-backed endpoint identity is Linux-only") }
	now := time.Now().UTC()
	deviceID := "device_cert_123"
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	cfg := Config{ServerURL: "https://euryphos.test", DeviceID: deviceID, DeviceToken: "device-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil { t.Fatal(err) }
	privateKeyPEM, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil { t.Fatal(err) }
	chain := endpointCertificateTestChain(t, deviceID, privateKeyPEM, now, nil)
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/devices/"+deviceID+"/identity/certificate" {
			t.Errorf("unexpected certificate request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer device-token" { t.Error("device credential missing") }
		var body struct { CSRPEM string `json:"csr_pem"` }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil { t.Errorf("decode CSR: %v", err) }
		if err := validateEndpointDeviceCSR(deviceID, privateKeyPEM, []byte(body.CSRPEM)); err != nil {
			t.Errorf("CSR does not match the local identity: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "issued", "device_id": deviceID, "certificate_chain_pem": string(chain),
			"fingerprint_sha256": "TEST", "serial_number": "03",
		})
	}))
	defer server.Close()
	cfg.ServerURL = server.URL
	client := &Client{cfg: cfg, http: server.Client(), configPath: configPath}
	if err := client.ensureEndpointDeviceCertificate(context.Background()); err != nil { t.Fatalf("first request: %v", err) }
	stored, exists, err := inspectProtectedIdentityFile(cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
	if err != nil || !exists { t.Fatalf("stored certificate unavailable: exists=%v err=%v", exists, err) }
	if err := validateEndpointDeviceCertificate(deviceID, privateKeyPEM, stored, time.Now().UTC()); err != nil {
		t.Fatalf("stored certificate invalid: %v", err)
	}
	if err := client.ensureEndpointDeviceCertificate(context.Background()); err != nil { t.Fatalf("second check: %v", err) }
	if requests != 1 { t.Fatalf("certificate endpoint called %d times; want one", requests) }
	info, err := os.Stat(cfg.DeviceCertificateFile)
	if err != nil { t.Fatal(err) }
	if info.Mode().Perm() != 0600 { t.Fatalf("certificate mode = %#o, want 0600", info.Mode().Perm()) }
}
