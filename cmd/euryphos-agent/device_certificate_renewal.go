package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	maxEndpointDeviceRenewalMetadataBytes = 32 << 10
	endpointDeviceRenewalVersion          = 1
)

type endpointDeviceCertificateRenewalResponse struct {
	Status                    string `json:"status"`
	DeviceID                  string `json:"device_id"`
	RotationID                string `json:"rotation_id"`
	CertificateChainPEM       string `json:"certificate_chain_pem"`
	FingerprintSHA256         string `json:"fingerprint_sha256"`
	SerialNumber              string `json:"serial_number"`
	PreviousFingerprintSHA256 string `json:"previous_fingerprint_sha256"`
	IssuedAt                    string `json:"issued_at"`
	ExpiresAt                 string `json:"expires_at"`
	Idempotent                bool   `json:"idempotent"`
}

type endpointDeviceCertificateRenewalMetadata struct {
	Version                   int    `json:"version"`
	DeviceID                  string `json:"device_id"`
	RotationID                string `json:"rotation_id"`
	CSRHash                   string `json:"csr_sha256"`
	FingerprintSHA256         string `json:"fingerprint_sha256"`
	SerialNumber              string `json:"serial_number"`
	PreviousFingerprintSHA256 string `json:"previous_fingerprint_sha256"`
	PreviousExpiresAt         string `json:"previous_expires_at,omitempty"`
	ActivationState           string `json:"activation_state,omitempty"`
	RollbackDeadline          string `json:"rollback_deadline,omitempty"`
	IssuedAt                  string `json:"issued_at"`
	ExpiresAt                 string `json:"expires_at"`
}

// endpointDeviceCertificateRenewalPaths returns the protected paths used for staged device certificate renewal.
func endpointDeviceCertificateRenewalPaths(configPath string) (keyPath, csrPath, chainPath, metadataPath string, err error) {
	if strings.TrimSpace(configPath) == "" {
		return "", "", "", "", errors.New("agent configuration path is required")
	}
	absoluteConfig, err := filepath.Abs(configPath)
	if err != nil {
		return "", "", "", "", fmt.Errorf("resolve Agent configuration path: %w", err)
	}
	dir := filepath.Dir(absoluteConfig)
	base := strings.TrimSuffix(filepath.Base(absoluteConfig), filepath.Ext(absoluteConfig))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "", "", "", "", errors.New("agent configuration filename is invalid")
	}
	return filepath.Join(dir, base+"-device-renewal-key.pem"),
		filepath.Join(dir, base+"-device-renewal.csr.pem"),
		filepath.Join(dir, base+"-device-renewal-cert-chain.pem"),
		filepath.Join(dir, base+"-device-renewal.json"), nil
}

// writeProtectedIdentityFileAtomicExclusive writes a protected identity file atomically without replacing an existing file.
func writeProtectedIdentityFileAtomicExclusive(path string, data []byte, maxBytes int) error {
	if len(data) == 0 || len(data) > maxBytes {
		return errors.New("staged endpoint identity data is empty or exceeds the allowed size")
	}
	dir := filepath.Dir(path)
	temporary, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create staged endpoint identity temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect staged endpoint identity temporary file: %w", err)
	}
	written, err := temporary.Write(data)
	if err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write staged endpoint identity temporary file: %w", err)
	}
	if written != len(data) {
		_ = temporary.Close()
		return errors.New("staged endpoint identity temporary-file write was incomplete")
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync staged endpoint identity temporary file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close staged endpoint identity temporary file: %w", err)
	}
	if err := os.Link(temporaryPath, path); err != nil {
		return fmt.Errorf("publish staged endpoint identity without replacement: %w", err)
	}
	if err := os.Remove(temporaryPath); err != nil {
		return fmt.Errorf("remove staged endpoint identity temporary link: %w", err)
	}
	return syncIdentityDirectory(dir)
}

// createEndpointDeviceCSRFromPrivateKey creates a device certificate request from the staged private key.
func createEndpointDeviceCSRFromPrivateKey(deviceID string, privateKeyPEM []byte) ([]byte, error) {
	if !validEndpointDeviceID(deviceID) {
		return nil, errors.New("device ID is not a valid endpoint certificate identity")
	}
	privateKey, err := parseEndpointPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	deviceURI, err := url.Parse("urn:euryphos:device:" + deviceID)
	if err != nil {
		return nil, fmt.Errorf("build endpoint identity URI: %w", err)
	}
	request := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: deviceCSRCommonName},
		URIs:    []*url.URL{deviceURI},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, request, privateKey)
	if err != nil {
		return nil, fmt.Errorf("create staged endpoint device CSR: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// ensureEndpointDeviceRenewalKeyCSR creates or reuses the staged renewal key and certificate request.
func ensureEndpointDeviceRenewalKeyCSR(configPath, deviceID string) ([]byte, []byte, error) {
	keyPath, csrPath, _, _, err := endpointDeviceCertificateRenewalPaths(configPath)
	if err != nil {
		return nil, nil, err
	}
	dir := filepath.Dir(keyPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, fmt.Errorf("create staged endpoint identity directory: %w", err)
	}
	if err := validatePrivateIdentityDirectory(dir); err != nil {
		return nil, nil, err
	}
	privateKeyPEM, hasKey, err := inspectProtectedIdentityFile(keyPath, maxDevicePrivateKeyBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("inspect staged endpoint private key: %w", err)
	}
	csrPEM, hasCSR, err := inspectProtectedIdentityFile(csrPath, maxDeviceCSRBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("inspect staged endpoint CSR: %w", err)
	}
	if !hasKey && hasCSR {
		return nil, nil, errors.New("staged renewal CSR exists without its private key; refusing to risk a mismatched key and certificate")
	}
	if !hasKey {
		privateKeyPEM, csrPEM, err = generateEndpointDeviceCSR(deviceID)
		if err != nil {
			return nil, nil, err
		}
		if err := writeProtectedIdentityFileAtomicExclusive(keyPath, privateKeyPEM, maxDevicePrivateKeyBytes); err != nil {
			return nil, nil, err
		}
		if err := writeProtectedIdentityFileAtomicExclusive(csrPath, csrPEM, maxDeviceCSRBytes); err != nil {
			return nil, nil, fmt.Errorf("staged renewal key is durable but CSR persistence failed; retry will reconstruct CSR from the same key: %w", err)
		}
	} else if !hasCSR {
		csrPEM, err = createEndpointDeviceCSRFromPrivateKey(deviceID, privateKeyPEM)
		if err != nil {
			return nil, nil, err
		}
		if err := writeProtectedIdentityFileAtomicExclusive(csrPath, csrPEM, maxDeviceCSRBytes); err != nil {
			return nil, nil, fmt.Errorf("reconstruct staged renewal CSR without replacing files: %w", err)
		}
	}
	if err := validateEndpointDeviceCSR(deviceID, privateKeyPEM, csrPEM); err != nil {
		return nil, nil, fmt.Errorf("staged endpoint renewal identity is invalid: %w", err)
	}
	return privateKeyPEM, csrPEM, nil
}

// parseEndpointDeviceCertificateLeaf extracts the leaf certificate from a device certificate chain.
func parseEndpointDeviceCertificateLeaf(chainPEM []byte) (*x509.Certificate, error) {
	remaining := bytes.TrimSpace(chainPEM)
	block, rest := pem.Decode(remaining)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
		return nil, errors.New("endpoint certificate chain does not begin with a valid leaf certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse endpoint certificate leaf: %w", err)
	}
	if len(bytes.TrimSpace(rest)) == 0 {
		return nil, errors.New("endpoint certificate chain is missing its issuing intermediate")
	}
	return leaf, nil
}

// endpointCertificateFingerprint returns the SHA-256 fingerprint of a device certificate.
func endpointCertificateFingerprint(leaf *x509.Certificate) string {
	if leaf == nil {
		return ""
	}
	digest := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(digest[:])
}

// validEndpointCertificateRotationID validates the identifier for a staged certificate rotation.
func validEndpointCertificateRotationID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil && len(decoded) == 16
}

// stageEndpointDeviceCertificateRenewal submits the staged device certificate request to the Server.
func (c *Client) stageEndpointDeviceCertificateRenewal(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if c == nil || c.configPath == "" || c.cfg.AgentAPIURL == "" ||
		c.cfg.DeviceID == "" || c.cfg.DevicePrivateKeyFile == "" || c.cfg.DeviceCertificateFile == "" {
		return errors.New("Linux device renewal requires the dedicated mTLS API URL and protected active device identity")
	}
	if err := validateServerURL(c.cfg.AgentAPIURL, false); err != nil {
		return fmt.Errorf("validate dedicated renewal mTLS API origin: %w", err)
	}
	activeKeyPEM, hasKey, err := inspectProtectedIdentityFile(c.cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
	if err != nil || !hasKey {
		return errors.New("protected active endpoint private key is unavailable or invalid")
	}
	activeChainPEM, hasCertificate, err := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
	if err != nil || !hasCertificate {
		return errors.New("protected active endpoint certificate is unavailable or invalid")
	}
	now := time.Now().UTC()
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, activeKeyPEM, activeChainPEM, now); err != nil {
		return fmt.Errorf("validate active endpoint identity before renewal staging: %w", err)
	}
	activeLeaf, err := parseEndpointDeviceCertificateLeaf(activeChainPEM)
	if err != nil {
		return err
	}
	activeFingerprint := endpointCertificateFingerprint(activeLeaf)
	if activeFingerprint == "" {
		return errors.New("active endpoint certificate fingerprint is unavailable")
	}

	stagedKeyPEM, stagedCSRPEM, err := ensureEndpointDeviceRenewalKeyCSR(c.configPath, c.cfg.DeviceID)
	if err != nil {
		return err
	}
	activeKey, err := parseEndpointPrivateKey(activeKeyPEM)
	if err != nil {
		return err
	}
	stagedKey, err := parseEndpointPrivateKey(stagedKeyPEM)
	if err != nil {
		return err
	}
	if activeKey.X.Cmp(stagedKey.X) == 0 && activeKey.Y.Cmp(stagedKey.Y) == 0 {
		return errors.New("staged renewal private key must be distinct from the active device key")
	}
	csrDigest := sha256.Sum256(stagedCSRPEM)
	csrFingerprint := hex.EncodeToString(csrDigest[:])
	_, _, chainPath, metadataPath, err := endpointDeviceCertificateRenewalPaths(c.configPath)
	if err != nil {
		return err
	}

	localChain, hasLocalChain, err := inspectProtectedIdentityFile(chainPath, maxEndpointDeviceCertificateBytes)
	if err != nil {
		return fmt.Errorf("inspect staged endpoint certificate chain: %w", err)
	}
	localMetadataBytes, hasLocalMetadata, err := inspectProtectedIdentityFile(metadataPath, maxEndpointDeviceRenewalMetadataBytes)
	if err != nil {
		return fmt.Errorf("inspect staged endpoint renewal metadata: %w", err)
	}
	var localMetadata endpointDeviceCertificateRenewalMetadata
	if hasLocalMetadata {
		if err := json.Unmarshal(localMetadataBytes, &localMetadata); err != nil {
			return fmt.Errorf("decode staged endpoint renewal metadata: %w", err)
		}
		if localMetadata.ActivationState != "" {
			return nil
		}
		if err := validateEndpointDeviceRenewalMetadata(localMetadata, c.cfg.DeviceID, csrFingerprint,
			activeFingerprint, activeLeaf, stagedKeyPEM, now, localChain, hasLocalChain); err != nil {
			return fmt.Errorf("validate previously staged endpoint renewal: %w", err)
		}
		if localMetadata.PreviousExpiresAt == "" {
			localMetadata.PreviousExpiresAt = activeLeaf.NotAfter.Format(time.RFC3339Nano)
			encoded, marshalErr := json.Marshal(localMetadata)
			if marshalErr != nil { return marshalErr }
			if writeErr := writeProtectedIdentityFileAtomicReplace(metadataPath, encoded, maxEndpointDeviceRenewalMetadataBytes); writeErr != nil {
				return fmt.Errorf("upgrade staged renewal metadata with previous certificate expiry: %w", writeErr)
			}
		}
		if hasLocalChain {
			return nil
		}
	}
	if hasLocalChain {
		if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, stagedKeyPEM, localChain, now); err != nil {
			return fmt.Errorf("validate partially persisted staged endpoint certificate: %w", err)
		}
		leaf, err := parseEndpointDeviceCertificateLeaf(localChain)
		if err != nil || !leaf.NotAfter.After(activeLeaf.NotAfter) {
			return errors.New("partially persisted staged certificate does not outlive the active device certificate")
		}
	}

	var response endpointDeviceCertificateRenewalResponse
	path := "/api/v1/devices/" + url.PathEscape(c.cfg.DeviceID) + "/identity/certificate/renewal"
	if err := c.request(ctx, http.MethodPost, path,
		map[string]string{"csr_pem": string(stagedCSRPEM)}, &response, c.cfg.DeviceToken); err != nil {
		var statusError *HTTPStatusError
		if errors.As(err, &statusError) && statusError.Code == "device_certificate_renewal_not_due" {
			return nil
		}
		return fmt.Errorf("request staged endpoint device certificate renewal over mTLS: %w", err)
	}
	if response.Status != "staged" || response.DeviceID != c.cfg.DeviceID ||
		!validEndpointCertificateRotationID(response.RotationID) || response.CertificateChainPEM == "" {
		return errors.New("Server returned an incomplete or mismatched staged device certificate renewal response")
	}
	chainPEM := []byte(response.CertificateChainPEM)
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, stagedKeyPEM, chainPEM, now); err != nil {
		return fmt.Errorf("staged endpoint device certificate does not match protected replacement key and device: %w", err)
	}
	leaf, err := parseEndpointDeviceCertificateLeaf(chainPEM)
	if err != nil {
		return err
	}
	if !leaf.NotAfter.After(activeLeaf.NotAfter) {
		return errors.New("staged endpoint device certificate does not outlive the active certificate")
	}
	if !strings.EqualFold(endpointCertificateFingerprint(leaf), response.FingerprintSHA256) ||
		!strings.EqualFold(leaf.SerialNumber.Text(16), response.SerialNumber) ||
		!strings.EqualFold(response.PreviousFingerprintSHA256, activeFingerprint) {
		return errors.New("staged endpoint device certificate fingerprint, serial or previous-identity binding does not match response metadata")
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, response.IssuedAt)
	if err != nil || !issuedAt.Equal(leaf.NotBefore) {
		return errors.New("staged endpoint certificate issued_at does not match the leaf certificate")
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, response.ExpiresAt)
	if err != nil || !expiresAt.Equal(leaf.NotAfter) ||
		!expiresAt.After(activeLeaf.NotAfter) || !now.Before(expiresAt) {
		return errors.New("staged endpoint certificate expires_at does not match the leaf or active identity")
	}
	metadata := endpointDeviceCertificateRenewalMetadata{
		Version: endpointDeviceRenewalVersion,
		DeviceID: c.cfg.DeviceID,
		RotationID: response.RotationID,
		CSRHash: csrFingerprint,
		FingerprintSHA256: response.FingerprintSHA256,
		SerialNumber: response.SerialNumber,
		PreviousFingerprintSHA256: response.PreviousFingerprintSHA256,
		PreviousExpiresAt: activeLeaf.NotAfter.Format(time.RFC3339Nano),
		IssuedAt: issuedAt.Format(time.RFC3339Nano),
		ExpiresAt: expiresAt.Format(time.RFC3339Nano),
	}
	if hasLocalMetadata && !endpointDeviceRenewalMetadataMatchesResponse(localMetadata, metadata) {
		return errors.New("Server retry response differs from locally persisted staged renewal metadata")
	}
	if hasLocalChain && !bytes.Equal(localChain, chainPEM) {
		return errors.New("Server retry response differs from locally persisted staged certificate chain")
	}
	if !hasLocalChain {
		if err := writeProtectedIdentityFileAtomicExclusive(chainPath, chainPEM, maxEndpointDeviceCertificateBytes); err != nil {
			return fmt.Errorf("persist staged endpoint certificate chain without replacement: %w", err)
		}
	}
	if !hasLocalMetadata {
		metadataBytes, err := json.Marshal(metadata)
		if err != nil {
			return fmt.Errorf("encode staged endpoint renewal metadata: %w", err)
		}
		if err := writeProtectedIdentityFileAtomicExclusive(metadataPath, metadataBytes, maxEndpointDeviceRenewalMetadataBytes); err != nil {
			return fmt.Errorf("persist staged endpoint renewal metadata without replacement: %w", err)
		}
	}
	return syncIdentityDirectory(filepath.Dir(chainPath))
}

// endpointDeviceRenewalMetadataMatchesResponse checks whether the Server response matches the staged renewal metadata.
func endpointDeviceRenewalMetadataMatchesResponse(a, b endpointDeviceCertificateRenewalMetadata) bool {
	return a.Version == b.Version && a.DeviceID == b.DeviceID && a.RotationID == b.RotationID &&
		a.CSRHash == b.CSRHash &&
		strings.EqualFold(a.FingerprintSHA256, b.FingerprintSHA256) &&
		strings.EqualFold(a.SerialNumber, b.SerialNumber) &&
		strings.EqualFold(a.PreviousFingerprintSHA256, b.PreviousFingerprintSHA256) &&
		(a.PreviousExpiresAt == "" || a.PreviousExpiresAt == b.PreviousExpiresAt) &&
		a.IssuedAt == b.IssuedAt && a.ExpiresAt == b.ExpiresAt
}

// validateEndpointDeviceRenewalMetadata validates the metadata returned for a staged certificate renewal.
func validateEndpointDeviceRenewalMetadata(metadata endpointDeviceCertificateRenewalMetadata,
	deviceID, csrFingerprint, activeFingerprint string, activeLeaf *x509.Certificate,
	stagedKeyPEM []byte, now time.Time, chainPEM []byte, hasChain bool) error {
	if metadata.Version != endpointDeviceRenewalVersion || metadata.DeviceID != deviceID ||
		metadata.CSRHash != csrFingerprint ||
		!strings.EqualFold(metadata.PreviousFingerprintSHA256, activeFingerprint) ||
		(metadata.PreviousExpiresAt != "" && metadata.PreviousExpiresAt != activeLeaf.NotAfter.Format(time.RFC3339Nano)) ||
		!validEndpointCertificateRotationID(metadata.RotationID) {
		return errors.New("staged renewal metadata does not match the current device, CSR, active certificate or rotation ID")
	}
	if !hasChain {
		return nil
	}
	if err := validateEndpointDeviceCertificate(deviceID, stagedKeyPEM, chainPEM, now); err != nil {
		return err
	}
	leaf, err := parseEndpointDeviceCertificateLeaf(chainPEM)
	if err != nil {
		return err
	}
	issuedAt, issuedErr := time.Parse(time.RFC3339Nano, metadata.IssuedAt)
	expiresAt, expiresErr := time.Parse(time.RFC3339Nano, metadata.ExpiresAt)
	if issuedErr != nil || expiresErr != nil || !issuedAt.Equal(leaf.NotBefore) ||
		!expiresAt.Equal(leaf.NotAfter) || !expiresAt.After(activeLeaf.NotAfter) ||
		!now.Before(expiresAt) ||
		!strings.EqualFold(endpointCertificateFingerprint(leaf), metadata.FingerprintSHA256) ||
		!strings.EqualFold(leaf.SerialNumber.Text(16), metadata.SerialNumber) {
		return errors.New("staged renewal metadata does not match the persisted replacement certificate")
	}
	return nil
}
