package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const maxEndpointDeviceCertificateBytes = 1 << 20

// ensureEndpointDeviceCertificate ensures the Agent has a valid Server-issued device certificate.
func (c *Client) ensureEndpointDeviceCertificate(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if c == nil || c.configPath == "" || c.cfg.DeviceID == "" || c.cfg.DeviceToken == "" ||
		c.cfg.DevicePrivateKeyFile == "" || c.cfg.DeviceCSRFile == "" || c.cfg.DeviceCertificateFile == "" {
		return errors.New("protected endpoint key, CSR, certificate path and enrolled credentials are required")
	}
	privateKeyPEM, hasKey, err := inspectProtectedIdentityFile(c.cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
	if err != nil || !hasKey {
		return errors.New("protected endpoint private key is unavailable or invalid")
	}
	if chainPEM, exists, err := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes); err != nil {
		return fmt.Errorf("inspect stored endpoint certificate: %w", err)
	} else if exists {
		// After certificate rotation the enrollment CSR remains a historical
		// artifact and is no longer required to match the active key. The
		// installed certificate is the authoritative key binding.
		if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, privateKeyPEM, chainPEM, time.Now().UTC()); err != nil {
			return fmt.Errorf("stored endpoint certificate failed validation; refusing silent replacement: %w", err)
		}
		return nil
	}
	csrPEM, hasCSR, err := inspectProtectedIdentityFile(c.cfg.DeviceCSRFile, maxDeviceCSRBytes)
	if err != nil || !hasCSR {
		return errors.New("protected endpoint CSR is unavailable or invalid")
	}
	if err := validateEndpointDeviceCSR(c.cfg.DeviceID, privateKeyPEM, csrPEM); err != nil {
		return fmt.Errorf("validate local endpoint identity before certificate request: %w", err)
	}

	var out struct {
		Status            string `json:"status"`
		DeviceID          string `json:"device_id"`
		CertificateChain  string `json:"certificate_chain_pem"`
		FingerprintSHA256 string `json:"fingerprint_sha256"`
		SerialNumber      string `json:"serial_number"`
	}
	requestBody := map[string]string{"csr_pem": string(csrPEM)}
	path := "/api/v1/devices/" + url.PathEscape(c.cfg.DeviceID) + "/identity/certificate"
	if err := c.request(ctx, "POST", path, requestBody, &out, c.cfg.DeviceToken); err != nil {
		return fmt.Errorf("request endpoint device certificate: %w", err)
	}
	if out.Status != "issued" || out.DeviceID != c.cfg.DeviceID || out.CertificateChain == "" {
		return errors.New("server returned an incomplete or mismatched endpoint certificate response")
	}
	chainPEM := []byte(out.CertificateChain)
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, privateKeyPEM, chainPEM, time.Now().UTC()); err != nil {
		return fmt.Errorf("server-issued endpoint certificate does not match the local device identity: %w", err)
	}
	if err := writeProtectedIdentityFileExclusive(c.cfg.DeviceCertificateFile, chainPEM, maxEndpointDeviceCertificateBytes); err != nil {
		return fmt.Errorf("store endpoint certificate without replacement: %w", err)
	}
	if err := syncIdentityDirectory(filepath.Dir(c.cfg.DeviceCertificateFile)); err != nil {
		_ = os.Remove(c.cfg.DeviceCertificateFile)
		return err
	}
	fmt.Fprintln(os.Stderr, "Euryphos endpoint certificate issued and stored")
	return nil
}

// validateEndpointDeviceCertificate validates the installed device certificate against the enrolled identity.
func validateEndpointDeviceCertificate(deviceID string, privateKeyPEM, chainPEM []byte, now time.Time) error {
	if !validEndpointDeviceID(deviceID) || now.IsZero() || len(chainPEM) == 0 || len(chainPEM) > maxEndpointDeviceCertificateBytes {
		return errors.New("endpoint device certificate validation input is invalid")
	}
	privateKey, err := parseEndpointPrivateKey(privateKeyPEM)
	if err != nil {
		return err
	}
	remaining := chainPEM
	certificates := make([]*x509.Certificate, 0, 2)
	for len(bytes.TrimSpace(remaining)) > 0 {
		block, rest := pem.Decode(bytes.TrimSpace(remaining))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return errors.New("endpoint certificate chain contains malformed PEM")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("parse endpoint certificate: %w", err)
		}
		certificates = append(certificates, certificate)
		if len(certificates) > 2 {
			return errors.New("endpoint certificate chain contains more than one issuing intermediate")
		}
		remaining = rest
	}
	if len(certificates) != 2 {
		return errors.New("endpoint certificate chain must contain a leaf and its direct issuing intermediate")
	}
	leaf, issuer := certificates[0], certificates[1]
	publicKey, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve == nil || publicKey.Curve.Params().Name != elliptic.P256().Params().Name ||
		publicKey.X.Cmp(privateKey.X) != 0 || publicKey.Y.Cmp(privateKey.Y) != 0 {
		return errors.New("endpoint certificate public key does not match the protected local private key")
	}
	if leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		leaf.Subject.CommonName != deviceCSRCommonName ||
		len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != "urn:euryphos:device:"+deviceID ||
		len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.EmailAddresses) != 0 ||
		leaf.Issuer.String() != issuer.Subject.String() || leaf.CheckSignatureFrom(issuer) != nil ||
		!issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!issuer.MaxPathLenZero || issuer.MaxPathLen != 0 ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("endpoint certificate does not match the exact device client-auth identity or current validity window")
	}
	return nil
}
