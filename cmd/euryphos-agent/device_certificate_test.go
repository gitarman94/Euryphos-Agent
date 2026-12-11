package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestEnsureEndpointDeviceCertificateFailsClosedWithoutNATSBootstrapCertificate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("protected file-backed endpoint identity is Linux-only")
	}
	deviceID := "device_cert_123"
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	cfg := Config{DeviceID: deviceID, DeviceToken: "enrolled-test-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	client := &Client{cfg: cfg, configPath: configPath}
	if err := client.ensureEndpointDeviceCertificate(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "NATS-issued endpoint certificate is unavailable") {
		t.Fatalf("missing device certificate did not fail closed for NATS enrollment recovery: %v", err)
	}
	privateKeyPEM, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	chain := endpointCertificateTestChain(t, deviceID, privateKeyPEM, time.Now().UTC(), nil)
	if err := writeProtectedIdentityFileExclusive(cfg.DeviceCertificateFile, chain, maxEndpointDeviceCertificateBytes); err != nil {
		t.Fatal(err)
	}
	if err := client.ensureEndpointDeviceCertificate(context.Background()); err != nil {
		t.Fatalf("validate NATS-provisioned local identity: %v", err)
	}
}
