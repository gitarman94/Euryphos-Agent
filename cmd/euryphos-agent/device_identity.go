package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	maxDevicePrivateKeyBytes = 64 << 10
	maxDeviceCSRBytes        = 256 << 10
	deviceCSRCommonName      = "Euryphos agent endpoint_device"
)

var commonNameOID = asn1.ObjectIdentifier{2, 5, 4, 3}
var extensionRequestOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
var subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}

// endpointDeviceCertificatePath returns the protected path for the installed device certificate.
func endpointDeviceCertificatePath(configPath string) (string, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", errors.New("agent configuration path is required")
	}
	absoluteConfig, err := filepath.Abs(configPath)
	if err != nil {
		return "", fmt.Errorf("resolve agent configuration path: %w", err)
	}
	dir := filepath.Dir(absoluteConfig)
	base := strings.TrimSuffix(filepath.Base(absoluteConfig), filepath.Ext(absoluteConfig))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "", errors.New("agent configuration filename is invalid")
	}
	return filepath.Join(dir, base+"-device-cert-chain.pem"), nil
}

// endpointDeviceIdentityPaths derives stable files beside the protected agent
// configuration. The private key never belongs in the JSON configuration.
func endpointDeviceIdentityPaths(configPath string) (string, string, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", "", errors.New("agent configuration path is required")
	}
	absoluteConfig, err := filepath.Abs(configPath)
	if err != nil {
		return "", "", fmt.Errorf("resolve agent configuration path: %w", err)
	}
	dir := filepath.Dir(absoluteConfig)
	base := strings.TrimSuffix(filepath.Base(absoluteConfig), filepath.Ext(absoluteConfig))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "", "", errors.New("agent configuration filename is invalid")
	}
	return filepath.Join(dir, base+"-device-key.pem"), filepath.Join(dir, base+"-device.csr.pem"), nil
}

// validEndpointDeviceID validates a Server-assigned device identifier.
func validEndpointDeviceID(value string) bool {
	if len(value) == 0 || len(value) > 128 || strings.Contains(value, "..") {
		return false
	}
	for index, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || index > 0 && (r == '-' || r == '_' || r == '.')) {
			return false
		}
	}
	return true
}

// generateEndpointDeviceCSR creates a P-256 key on the endpoint. The CSR
// contains only the exact endpoint-device URI SAN that the server PKI
// contract expects; it cannot request DNS names or additional identities.
func generateEndpointDeviceCSR(deviceID string) ([]byte, []byte, error) {
	if !validEndpointDeviceID(deviceID) {
		return nil, nil, errors.New("device ID is not a valid endpoint certificate identity")
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate endpoint private key: %w", err)
	}
	deviceURI, err := url.Parse("urn:euryphos:device:" + deviceID)
	if err != nil {
		return nil, nil, fmt.Errorf("build endpoint identity URI: %w", err)
	}
	request := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: deviceCSRCommonName},
		URIs:    []*url.URL{deviceURI},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, request, privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create endpoint device CSR: %w", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal endpoint private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// parseEndpointPrivateKey parses the Agent endpoint private key.
func parseEndpointPrivateKey(data []byte) (*ecdsa.PrivateKey, error) {
	data = []byte(strings.TrimSpace(string(data)))
	if !strings.HasPrefix(string(data), "-----BEGIN ") {
		return nil, errors.New("endpoint private key PEM is malformed")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("endpoint private key PEM is malformed")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("endpoint private key is not valid PKCS#8")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve.Params().Name != elliptic.P256().Params().Name || key.X == nil || key.Y == nil || key.D == nil {
		return nil, errors.New("endpoint private key must be ECDSA P-256")
	}
	return key, nil
}

// parseEndpointCSR parses and validates a device certificate request.
func parseEndpointCSR(data []byte) (*x509.CertificateRequest, error) {
	data = []byte(strings.TrimSpace(string(data)))
	if !strings.HasPrefix(string(data), "-----BEGIN ") {
		return nil, errors.New("endpoint CSR PEM is malformed")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("endpoint CSR PEM is malformed")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, errors.New("endpoint CSR is invalid")
	}
	if err := request.CheckSignature(); err != nil {
		return nil, fmt.Errorf("endpoint CSR signature is invalid: %w", err)
	}
	return request, nil
}

// validateEndpointDeviceCSR checks a CSR against the Server-assigned device identity.
func validateEndpointDeviceCSR(deviceID string, privateKeyPEM, csrPEM []byte) error {
	if !validEndpointDeviceID(deviceID) {
		return errors.New("device ID is not a valid endpoint certificate identity")
	}
	privateKey, err := parseEndpointPrivateKey(privateKeyPEM)
	if err != nil {
		return err
	}
	request, err := parseEndpointCSR(csrPEM)
	if err != nil {
		return err
	}
	publicKey, ok := request.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve == nil || publicKey.Curve.Params().Name != elliptic.P256().Params().Name ||
		publicKey.X.Cmp(privateKey.X) != 0 || publicKey.Y.Cmp(privateKey.Y) != 0 {
		return errors.New("endpoint CSR public key does not match the stored P-256 private key")
	}
	if request.Subject.CommonName != deviceCSRCommonName ||
		len(request.Subject.Country) != 0 || len(request.Subject.Organization) != 0 ||
		len(request.Subject.OrganizationalUnit) != 0 || len(request.Subject.Locality) != 0 ||
		len(request.Subject.Province) != 0 || len(request.Subject.StreetAddress) != 0 ||
		len(request.Subject.PostalCode) != 0 || len(request.Subject.Names) != 1 ||
		!request.Subject.Names[0].Type.Equal(commonNameOID) ||
		request.Subject.Names[0].Value != deviceCSRCommonName {
		return errors.New("endpoint CSR subject does not match the approved device identity")
	}
	expectedURI := "urn:euryphos:device:" + deviceID
	if len(request.URIs) != 1 || request.URIs[0] == nil || request.URIs[0].String() != expectedURI ||
		len(request.DNSNames) != 0 || len(request.IPAddresses) != 0 || len(request.EmailAddresses) != 0 {
		return errors.New("endpoint CSR SANs do not exactly match the device ID")
	}
	if len(request.Extensions) != 1 || !request.Extensions[0].Id.Equal(subjectAltNameOID) ||
		len(request.Attributes) != 1 || !request.Attributes[0].Type.Equal(extensionRequestOID) ||
		len(request.Attributes[0].Value) != 1 || len(request.Attributes[0].Value[0]) != 1 ||
		!request.Attributes[0].Value[0][0].Type.Equal(subjectAltNameOID) {
		return errors.New("endpoint CSR contains unexpected requested extensions or attributes")
	}
	return nil
}

// validatePrivateIdentityDirectory checks that the private identity directory has safe ownership and permissions.
func validatePrivateIdentityDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect endpoint identity directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("endpoint identity directory must be a real directory, not a symlink")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Clean(resolved) != filepath.Clean(path) {
		return errors.New("endpoint identity directory path must not traverse symlinks")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return errors.New("endpoint identity directory must not be accessible by group or other users")
	}
	return nil
}

// syncIdentityDirectory creates or secures the private identity directory.
func syncIdentityDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open endpoint identity directory for sync: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync endpoint identity directory: %w", err)
	}
	return nil
}

// inspectProtectedIdentityFile checks the type, ownership and permissions of a protected identity file.
func inspectProtectedIdentityFile(path string, maxBytes int64) ([]byte, bool, error) {
	linkInfo, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("inspect endpoint identity file: %w", err)
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 || !linkInfo.Mode().IsRegular() {
		return nil, false, errors.New("endpoint identity file must be a regular non-symlink file")
	}
	if linkInfo.Size() <= 0 || linkInfo.Size() > maxBytes {
		return nil, false, errors.New("endpoint identity file size is outside the allowed bound")
	}
	if runtime.GOOS != "windows" && (linkInfo.Mode().Perm()&0077 != 0 ||
		linkInfo.Mode().Perm()&0400 == 0 ||
		linkInfo.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0) {
		return nil, false, errors.New("endpoint identity file must be owner-readable only and must not have special mode bits")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false, fmt.Errorf("open endpoint identity file: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("inspect opened endpoint identity file: %w", err)
	}
	if !os.SameFile(linkInfo, openedInfo) {
		return nil, false, errors.New("endpoint identity file changed while it was being opened")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if readErr != nil {
		return nil, false, fmt.Errorf("read endpoint identity file: %w", readErr)
	}
	if int64(len(data)) > maxBytes {
		return nil, false, errors.New("endpoint identity file exceeds the allowed size")
	}
	return data, true, nil
}

// writeProtectedIdentityFileExclusive creates a protected identity file without replacing an existing file.
func writeProtectedIdentityFileExclusive(path string, data []byte, maxBytes int) error {
	if len(data) == 0 || len(data) > maxBytes {
		return errors.New("endpoint identity data is empty or exceeds the allowed size")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create endpoint identity file without replacement: %w", err)
	}
	created := true
	defer func() {
		_ = file.Close()
		if created {
			_ = os.Remove(path)
		}
	}()
	if err := file.Chmod(0600); err != nil {
		return fmt.Errorf("protect endpoint identity file: %w", err)
	}
	written, err := file.Write(data)
	if err != nil {
		return fmt.Errorf("write endpoint identity file: %w", err)
	}
	if written != len(data) {
		return errors.New("endpoint identity file write was incomplete")
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync endpoint identity file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close endpoint identity file: %w", err)
	}
	created = false
	return nil
}

// validateEndpointDeviceIdentityPlatform prevents unsupported platforms from
// creating a Server-side device record before the Agent can protect its device key.
func validateEndpointDeviceIdentityPlatform(goos string) error {
	if goos == "linux" {
		return nil
	}
	if strings.TrimSpace(goos) == "" {
		goos = "unknown"
	}
	return fmt.Errorf(
		"NATS device-certificate enrollment is currently Linux-only; protected native endpoint private-key storage is not implemented for %s",
		goos,
	)
}

// ensureEndpointDeviceIdentity creates the endpoint key and matching CSR once,
// or validates the existing pair. It never silently replaces a partial,
// mismatched or changed identity. The CSR is local only in this milestone.
func ensureEndpointDeviceIdentity(configPath string, cfg *Config) error {
	// Windows and macOS require native protected private-key storage before
	// device identity can be created. Fail explicitly rather than allowing a
	// later NATS authentication attempt with no device identity.
	if err := validateEndpointDeviceIdentityPlatform(runtime.GOOS); err != nil {
		return err
	}
	if cfg == nil || cfg.DeviceID == "" || cfg.DeviceToken == "" {
		return errors.New("enrolled device credentials are required before creating a device identity")
	}
	if !validEndpointDeviceID(cfg.DeviceID) {
		return errors.New("enrolled device ID cannot be used as an endpoint certificate identity")
	}
	keyPath, csrPath, err := endpointDeviceIdentityPaths(configPath)
	if err != nil {
		return err
	}
	if cfg.DevicePrivateKeyFile != "" && filepath.Clean(cfg.DevicePrivateKeyFile) != keyPath {
		return errors.New("configured endpoint private-key path does not match the protected agent configuration location")
	}
	if cfg.DeviceCSRFile != "" && filepath.Clean(cfg.DeviceCSRFile) != csrPath {
		return errors.New("configured endpoint CSR path does not match the protected agent configuration location")
	}
	certificatePath, err := endpointDeviceCertificatePath(configPath)
	if err != nil {
		return err
	}
	if cfg.DeviceCertificateFile != "" && filepath.Clean(cfg.DeviceCertificateFile) != certificatePath {
		return errors.New("configured endpoint certificate path does not match the protected agent configuration location")
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		return fmt.Errorf("create endpoint identity directory: %w", err)
	}
	if err := validatePrivateIdentityDirectory(filepath.Dir(keyPath)); err != nil {
		return err
	}

	privateKeyPEM, hasKey, err := inspectProtectedIdentityFile(keyPath, maxDevicePrivateKeyBytes)
	if err != nil {
		return fmt.Errorf("endpoint private key: %w", err)
	}
	csrPEM, hasCSR, err := inspectProtectedIdentityFile(csrPath, maxDeviceCSRBytes)
	if err != nil {
		return fmt.Errorf("endpoint CSR: %w", err)
	}
	if hasKey != hasCSR {
		return errors.New("endpoint identity is incomplete (only one of private key and CSR exists); refusing to replace either file")
	}
	certificatePEM, hasCertificate, err := inspectProtectedIdentityFile(certificatePath, maxEndpointDeviceCertificateBytes)
	if err != nil {
		return fmt.Errorf("endpoint device certificate: %w", err)
	}
	if !hasKey && hasCertificate {
		return errors.New("installed endpoint certificate exists without its active private key; refusing to generate a replacement identity")
	}
	if !hasKey {
		privateKeyPEM, csrPEM, err = generateEndpointDeviceCSR(cfg.DeviceID)
		if err != nil {
			return err
		}
		if err := writeProtectedIdentityFileExclusive(keyPath, privateKeyPEM, maxDevicePrivateKeyBytes); err != nil {
			return err
		}
		if err := writeProtectedIdentityFileExclusive(csrPath, csrPEM, maxDeviceCSRBytes); err != nil {
			_ = os.Remove(keyPath)
			return err
		}
		hasCertificate = false
	} else if hasCertificate {
		// The enrollment CSR is a historical request. A legitimate certificate
		// rotation replaces the active key/certificate pair but does not rewrite
		// that original request. Once a certificate exists, validate the active
		// certificate against the active private key instead of requiring the
		// stale enrollment CSR to match the rotated key.
		if err := validateEndpointDeviceCertificate(cfg.DeviceID, privateKeyPEM, certificatePEM, time.Now().UTC()); err != nil {
			return fmt.Errorf("stored endpoint certificate does not match the active private key: %w", err)
		}
	} else {
		if err := validateEndpointDeviceCSR(cfg.DeviceID, privateKeyPEM, csrPEM); err != nil {
			return fmt.Errorf("stored endpoint identity failed validation before certificate issuance: %w", err)
		}
	}
	if !hasCertificate {
		if err := validateEndpointDeviceCSR(cfg.DeviceID, privateKeyPEM, csrPEM); err != nil {
			return fmt.Errorf("endpoint identity is invalid before certificate issuance: %w", err)
		}
	}
	if err := syncIdentityDirectory(filepath.Dir(keyPath)); err != nil {
		return err
	}
	cfg.DevicePrivateKeyFile = keyPath
	cfg.DeviceCSRFile = csrPath
	cfg.DeviceCertificateFile = certificatePath
	return nil
}
