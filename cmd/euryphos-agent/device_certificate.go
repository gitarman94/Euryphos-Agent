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
	"runtime"
	"time"
)

const maxEndpointDeviceCertificateBytes = 1 << 20

// ensureEndpointDeviceCertificate validates the device certificate provisioned
// by the restricted NATS bootstrap flow. Routine Agent operation never obtains
// or replaces a device certificate over HTTPS.
func (c *Client) ensureEndpointDeviceCertificate(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if c == nil || ctx == nil || c.configPath == "" || c.cfg.DeviceID == "" ||
		c.cfg.DevicePrivateKeyFile == "" || c.cfg.DeviceCertificateFile == "" {
		return errors.New("protected endpoint key, certificate path and device identity are required")
	}
	privateKeyPEM, hasKey, err := inspectProtectedIdentityFile(c.cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
	if err != nil || !hasKey {
		return errors.New("protected endpoint private key is unavailable or invalid")
	}
	chainPEM, hasCertificate, err := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
	if err != nil {
		return fmt.Errorf("inspect stored endpoint certificate: %w", err)
	}
	if !hasCertificate {
		return errors.New("NATS-issued endpoint certificate is unavailable; rerun the restricted NATS enrollment recovery flow")
	}
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, privateKeyPEM, chainPEM, time.Now().UTC()); err != nil {
		return fmt.Errorf("stored endpoint certificate failed validation; refusing replacement: %w", err)
	}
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
