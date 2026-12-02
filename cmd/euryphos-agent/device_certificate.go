package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"strings"
	"time"
)

const (
	maxEndpointDeviceCertificateBytes = 1 << 20
	endpointDeviceRenewalWindow = 30 * 24 * time.Hour
)

func endpointCertificateMetadata(chainPEM []byte) (*x509.Certificate, string, string, error) {
	if len(chainPEM) == 0 || len(chainPEM) > maxEndpointDeviceCertificateBytes {
		return nil, "", "", errors.New("endpoint certificate chain is empty or oversized")
	}
	remaining := chainPEM
	certificates := make([]*x509.Certificate, 0, 2)
	for len(bytes.TrimSpace(remaining)) > 0 {
		block, rest := pem.Decode(bytes.TrimSpace(remaining))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, "", "", errors.New("endpoint certificate chain contains malformed PEM")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, "", "", fmt.Errorf("parse endpoint certificate metadata: %w", err)
		}
		certificates = append(certificates, certificate)
		if len(certificates) > 2 {
			return nil, "", "", errors.New("endpoint certificate chain contains more than one issuing intermediate")
		}
		remaining = rest
	}
	if len(certificates) != 2 {
		return nil, "", "", errors.New("endpoint certificate chain must contain a leaf and direct issuing intermediate")
	}
	leaf := certificates[0]
	digest := sha256.Sum256(leaf.Raw)
	return leaf, strings.ToUpper(hex.EncodeToString(digest[:])),
		strings.ToUpper(leaf.SerialNumber.Text(16)), nil
}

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
	csrPEM, hasCSR, err := inspectProtectedIdentityFile(c.cfg.DeviceCSRFile, maxDeviceCSRBytes)
	if err != nil || !hasCSR {
		return errors.New("protected endpoint CSR is unavailable or invalid")
	}
	if err := validateEndpointDeviceCSR(c.cfg.DeviceID, privateKeyPEM, csrPEM); err != nil {
		return fmt.Errorf("validate local endpoint identity before certificate request: %w", err)
	}
	if chainPEM, exists, err := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes); err != nil {
		return fmt.Errorf("inspect stored endpoint certificate: %w", err)
	} else if exists {
		now := time.Now().UTC()
		if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, privateKeyPEM, chainPEM, now); err != nil {
			return fmt.Errorf("stored endpoint certificate failed validation; refusing silent replacement: %w", err)
		}
		if c.cfg.AgentAPIURL == "" {
			return nil
		}
		activeLeaf, _, _, metadataErr := endpointCertificateMetadata(chainPEM)
		if metadataErr != nil {
			return fmt.Errorf("inspect active endpoint certificate metadata: %w", metadataErr)
		}
		if activeLeaf.NotAfter.Sub(now) > endpointDeviceRenewalWindow {
			return nil
		}
		return c.ensureEndpointDeviceCertificateRenewal(ctx, privateKeyPEM, chainPEM, activeLeaf)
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


// ensureEndpointDeviceCertificateRenewal prepares and stores a replacement
// identity separately from the active one. It authenticates the request with
// the current mTLS certificate and never changes the active key/certificate.
// Cutover and revocation are intentionally separate milestones.
func (c *Client) ensureEndpointDeviceCertificateRenewal(ctx context.Context, activePrivateKeyPEM, activeChainPEM []byte, activeLeaf *x509.Certificate) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if c == nil || c.configPath == "" || c.cfg.AgentAPIURL == "" ||
		c.cfg.DeviceID == "" || c.cfg.DevicePrivateKeyFile == "" || c.cfg.DeviceCertificateFile == "" ||
		activeLeaf == nil {
		return errors.New("active endpoint identity and dedicated mTLS configuration are required for renewal")
	}
	now := time.Now().UTC()
	if !now.Before(activeLeaf.NotAfter) {
		return errors.New("expired active endpoint certificate cannot stage authenticated renewal")
	}
	if activeLeaf.NotAfter.Sub(now) > endpointDeviceRenewalWindow {
		return nil
	}
	activeLeaf, activeFingerprint, _, err := endpointCertificateMetadata(activeChainPEM)
	if err != nil {
		return fmt.Errorf("inspect active endpoint certificate: %w", err)
	}
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, activePrivateKeyPEM, activeChainPEM, now); err != nil {
		return fmt.Errorf("validate active endpoint identity before renewal: %w", err)
	}

	keyPath, csrPath, certificatePath, err := endpointDeviceRenewalPaths(c.configPath)
	if err != nil {
		return err
	}
	if err := validatePrivateIdentityDirectory(filepath.Dir(keyPath)); err != nil {
		return err
	}
	stagedKeyPEM, hasKey, err := inspectProtectedIdentityFile(keyPath, maxDevicePrivateKeyBytes)
	if err != nil {
		return fmt.Errorf("inspect staged renewal private key: %w", err)
	}
	stagedCSRPEM, hasCSR, err := inspectProtectedIdentityFile(csrPath, maxDeviceCSRBytes)
	if err != nil {
		return fmt.Errorf("inspect staged renewal CSR: %w", err)
	}
	stagedChainPEM, hasCertificate, err := inspectProtectedIdentityFile(certificatePath, maxEndpointDeviceCertificateBytes)
	if err != nil {
		return fmt.Errorf("inspect staged renewal certificate: %w", err)
	}
	if hasKey != hasCSR || hasKey != hasCertificate && hasCertificate {
		return errors.New("staged endpoint renewal files are incomplete; refusing to replace any staged identity")
	}
	if !hasKey {
		if c.cfg.DeviceCertificateRotationID != "" {
			return errors.New("server rotation ID exists but local staged key/CSR/certificate files are missing; administrator recovery is required")
		}
		stagedKeyPEM, stagedCSRPEM, err = generateEndpointDeviceCSR(c.cfg.DeviceID)
		if err != nil {
			return fmt.Errorf("generate staged endpoint renewal identity: %w", err)
		}
		if err := writeProtectedIdentityFileExclusive(keyPath, stagedKeyPEM, maxDevicePrivateKeyBytes); err != nil {
			return err
		}
		if err := writeProtectedIdentityFileExclusive(csrPath, stagedCSRPEM, maxDeviceCSRBytes); err != nil {
			_ = os.Remove(keyPath)
			return err
		}
		if err := syncIdentityDirectory(filepath.Dir(keyPath)); err != nil {
			_ = os.Remove(keyPath)
			_ = os.Remove(csrPath)
			return err
		}
	} else {
		if err := validateEndpointDeviceCSR(c.cfg.DeviceID, stagedKeyPEM, stagedCSRPEM); err != nil {
			return fmt.Errorf("validate persisted staged renewal identity: %w", err)
		}
	}

	var out struct {
		Status                    string `json:"status"`
		DeviceID                  string `json:"device_id"`
		RotationID                string `json:"rotation_id"`
		CertificateChainPEM       string `json:"certificate_chain_pem"`
		FingerprintSHA256         string `json:"fingerprint_sha256"`
		SerialNumber              string `json:"serial_number"`
		PreviousFingerprintSHA256 string `json:"previous_fingerprint_sha256"`
		IssuedAt                  string `json:"issued_at"`
		ExpiresAt                 string `json:"expires_at"`
		Idempotent                 bool   `json:"idempotent"`
	}
	path := "/api/v1/devices/" + url.PathEscape(c.cfg.DeviceID) + "/identity/certificate/renewal"
	requestBody := map[string]string{"csr_pem": string(stagedCSRPEM)}
	if err := c.request(ctx, http.MethodPost, path, requestBody, &out, ""); err != nil {
		return fmt.Errorf("request staged endpoint certificate renewal: %w", err)
	}
	if out.Status != "staged" || out.DeviceID != c.cfg.DeviceID ||
		len(out.RotationID) != 36 || strings.TrimSpace(out.RotationID) != out.RotationID ||
		out.CertificateChainPEM == "" || out.FingerprintSHA256 == "" || out.SerialNumber == "" ||
		out.PreviousFingerprintSHA256 == "" || out.IssuedAt == "" || out.ExpiresAt == "" {
		return errors.New("server returned an incomplete or mismatched staged endpoint renewal response")
	}
	if c.cfg.DeviceCertificateRotationID != "" && c.cfg.DeviceCertificateRotationID != out.RotationID {
		return errors.New("server staged a different endpoint certificate rotation ID than the locally recorded rotation")
	}
	if !strings.EqualFold(out.PreviousFingerprintSHA256, activeFingerprint) {
		return errors.New("server staged renewal against a different active endpoint certificate")
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, out.IssuedAt)
	if err != nil {
		return errors.New("server returned an invalid staged certificate issued_at value")
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, out.ExpiresAt)
	if err != nil {
		return errors.New("server returned an invalid staged certificate expires_at value")
	}
	stagedChainPEMResponse := []byte(out.CertificateChainPEM)
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, stagedKeyPEM, stagedChainPEMResponse, now); err != nil {
		return fmt.Errorf("validate staged server-issued endpoint certificate: %w", err)
	}
	stagedLeaf, stagedFingerprint, stagedSerial, err := endpointCertificateMetadata(stagedChainPEMResponse)
	if err != nil {
		return err
	}
	if !stagedLeaf.NotAfter.After(activeLeaf.NotAfter) || !stagedLeaf.NotAfter.After(activeLeaf.NotAfter) ||
		!stagedLeaf.NotAfter.Equal(expiresAt) || !stagedLeaf.NotBefore.Equal(issuedAt) ||
		!strings.EqualFold(stagedFingerprint, out.FingerprintSHA256) ||
		!strings.EqualFold(stagedSerial, out.SerialNumber) {
		return errors.New("staged certificate metadata does not match the server response or extend the active certificate lifetime")
	}
	if hasCertificate {
		if !bytes.Equal(stagedChainPEM, stagedChainPEMResponse) {
			return errors.New("locally staged certificate differs from the server's current staged rotation; refusing replacement")
		}
	} else {
		if err := writeProtectedIdentityFileExclusive(certificatePath, stagedChainPEMResponse, maxEndpointDeviceCertificateBytes); err != nil {
			return fmt.Errorf("store staged endpoint certificate without replacement: %w", err)
		}
		if err := syncIdentityDirectory(filepath.Dir(certificatePath)); err != nil {
			_ = os.Remove(certificatePath)
			return err
		}
	}
	if c.cfg.DeviceCertificateRotationID == "" {
		c.cfg.DeviceCertificateRotationID = out.RotationID
		if err := c.persistConfig(); err != nil {
			c.cfg.DeviceCertificateRotationID = ""
			return fmt.Errorf("persist staged endpoint rotation ID: %w", err)
		}
	}
	return nil
}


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
