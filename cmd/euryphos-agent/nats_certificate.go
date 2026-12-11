package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

type natsBootstrapCertificateRequest struct {
	ProtocolVersion int    `json:"protocol_version"`
	Operation       string `json:"operation"`
	DeviceID        string `json:"device_id"`
	DeviceToken     string `json:"device_token"`
	CSRPEM          string `json:"csr_pem"`
}

type natsBootstrapCertificateResponse struct {
	ProtocolVersion  int    `json:"protocol_version"`
	ServerCRLProtocolVersion int `json:"server_crl_protocol_version,omitempty"`
	ServerCRLIssuerCertificatePEM string `json:"server_crl_issuer_certificate_pem,omitempty"`
	ServerCRLPEM string `json:"server_crl_pem,omitempty"`
	ServerCRLNumber string `json:"server_crl_number,omitempty"`
	ServerCRLThisUpdate time.Time `json:"server_crl_this_update,omitempty"`
	ServerCRLNextUpdate time.Time `json:"server_crl_next_update,omitempty"`
	ServerCRLRevokedCount int `json:"server_crl_revoked_count,omitempty"`
	Status           string `json:"status,omitempty"`
	DeviceID         string `json:"device_id,omitempty"`
	CertificateChain string `json:"certificate_chain_pem,omitempty"`
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
	SerialNumber     string `json:"serial_number,omitempty"`
	IssuedAt         string `json:"issued_at,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	Idempotent       bool   `json:"idempotent"`
	Error            string `json:"error,omitempty"`
}

// decodeNATSBootstrapCertificateResponse decodes and validates the NATS bootstrap certificate response.
func decodeNATSBootstrapCertificateResponse(
	payload []byte,
	deviceID string,
) (natsBootstrapCertificateResponse, error) {
	if len(payload) == 0 || len(payload) > 2<<20 {
		return natsBootstrapCertificateResponse{}, errors.New("NATS certificate response is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var result natsBootstrapCertificateResponse
	if err := decoder.Decode(&result); err != nil {
		return natsBootstrapCertificateResponse{}, errors.New("NATS certificate response is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return natsBootstrapCertificateResponse{}, errors.New("NATS certificate response contains trailing JSON")
	}
	if result.ProtocolVersion != natsBootstrapProtocolVersion {
		return natsBootstrapCertificateResponse{}, errors.New("Server returned an unsupported NATS certificate protocol version")
	}
	if result.Error != "" {
		if !validNATSBootstrapErrorCode(result.Error) {
			return natsBootstrapCertificateResponse{}, errors.New("Server returned an invalid NATS certificate error code")
		}
		return natsBootstrapCertificateResponse{}, fmt.Errorf("NATS device certificate issuance was rejected: %s", result.Error)
	}
	if result.Status != "issued" || result.DeviceID != deviceID ||
		result.CertificateChain == "" || result.FingerprintSHA256 == "" || result.SerialNumber == "" {
		return natsBootstrapCertificateResponse{}, errors.New("Server returned an incomplete or mismatched NATS device certificate response")
	}
	if result.ServerCRLProtocolVersion != 1 || result.ServerCRLIssuerCertificatePEM == "" ||
		result.ServerCRLPEM == "" || result.ServerCRLNumber == "" ||
		result.ServerCRLThisUpdate.IsZero() || result.ServerCRLNextUpdate.IsZero() ||
		!result.ServerCRLNextUpdate.After(result.ServerCRLThisUpdate) || result.ServerCRLRevokedCount < 0 {
		return natsBootstrapCertificateResponse{}, errors.New("Server returned incomplete signed CRL bootstrap material")
	}
	issuer, err := parseEndpointDeviceServerCRLIssuer([]byte(result.ServerCRLIssuerCertificatePEM))
	if err != nil {
		return natsBootstrapCertificateResponse{}, fmt.Errorf("validate NATS bootstrap Server CRL issuer: %w", err)
	}
	_, metadata, err := inspectEndpointDeviceServerCRL([]byte(result.ServerCRLPEM), issuer, time.Now().UTC(), false)
	if err != nil || metadata.Number.String() != result.ServerCRLNumber ||
		!metadata.ThisUpdate.Equal(result.ServerCRLThisUpdate) ||
		!metadata.NextUpdate.Equal(result.ServerCRLNextUpdate) ||
		metadata.RevokedCount != result.ServerCRLRevokedCount {
		return natsBootstrapCertificateResponse{}, errors.New("NATS bootstrap Server CRL signature or metadata is invalid")
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, result.IssuedAt)
	if err != nil {
		return natsBootstrapCertificateResponse{}, errors.New("Server returned an invalid NATS certificate issuance timestamp")
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, result.ExpiresAt)
	if err != nil || !expiresAt.After(issuedAt) {
		return natsBootstrapCertificateResponse{}, errors.New("Server returned an invalid NATS certificate expiry timestamp")
	}
	return result, nil
}

// marshalNATSBootstrapCertificateRequest encodes the Agent certificate request for NATS bootstrap.
func marshalNATSBootstrapCertificateRequest(
	deviceID, deviceToken string,
	csrPEM []byte,
) ([]byte, error) {
	if !validNATSBootstrapDeviceID(deviceID) || !validNATSBootstrapDeviceToken(deviceToken) ||
		len(csrPEM) == 0 || len(csrPEM) > maxAgentNATSBootstrapPayload ||
		!bytes.HasPrefix(csrPEM, []byte("-----BEGIN CERTIFICATE REQUEST-----")) {
		return nil, errors.New("NATS certificate request identity, token or CSR is invalid")
	}
	return json.Marshal(natsBootstrapCertificateRequest{
		ProtocolVersion: natsBootstrapProtocolVersion,
		Operation: "certificate",
		DeviceID: deviceID,
		DeviceToken: deviceToken,
		CSRPEM: string(csrPEM),
	})
}

// requestNATSBootstrapDeviceCertificate requests a Server-issued device certificate through NATS bootstrap.
func requestNATSBootstrapDeviceCertificate(
	ctx context.Context,
	config AgentNATSConfig,
	bootstrapToken, deviceID, deviceToken string,
	csrPEM []byte,
) (natsBootstrapCertificateResponse, error) {
	if ctx == nil {
		return natsBootstrapCertificateResponse{}, errors.New("NATS certificate request context is required")
	}
	payload, err := marshalNATSBootstrapCertificateRequest(deviceID, deviceToken, csrPEM)
	if err != nil {
		return natsBootstrapCertificateResponse{}, err
	}
	response, err := requestAgentNATSBootstrap(ctx, config, bootstrapToken, payload)
	if err != nil {
		return natsBootstrapCertificateResponse{}, err
	}
	return decodeNATSBootstrapCertificateResponse(response, deviceID)
}

// requestNATSBootstrapDeviceCertificateFromEnvironment requests a device certificate using the configured bootstrap environment.
func requestNATSBootstrapDeviceCertificateFromEnvironment(
	bootstrapToken, deviceID, deviceToken string,
	csrPEM []byte,
) (natsBootstrapCertificateResponse, error) {
	config, err := agentNATSBootstrapConfigFromEnvironment()
	if err != nil {
		return natsBootstrapCertificateResponse{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return requestNATSBootstrapDeviceCertificate(ctx, config, bootstrapToken, deviceID, deviceToken, csrPEM)
}

// ensureNATSBootstrapDeviceCertificate obtains the public certificate chain
// using the restricted one-time NATS bootstrap exchange. The private key never
// leaves the endpoint, and an interrupted response can be retried idempotently
// with the same persisted CSR and per-device token.
func (c *Client) ensureNATSBootstrapDeviceCertificate(bootstrapToken string) error {
	if runtime.GOOS != "linux" {
		return errors.New("protected endpoint identity storage is not implemented on this platform")
	}
	if c == nil || c.cfg.DeviceID == "" || c.cfg.DeviceToken == "" ||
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
		return fmt.Errorf("validate local endpoint identity before NATS certificate request: %w", err)
	}
	if chainPEM, exists, err := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes); err != nil {
		return fmt.Errorf("inspect stored endpoint certificate: %w", err)
	} else if exists {
		if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, privateKeyPEM, chainPEM, time.Now().UTC()); err != nil {
			return fmt.Errorf("stored endpoint certificate failed validation; refusing silent replacement: %w", err)
		}
		return nil
	}

	result, err := requestNATSBootstrapDeviceCertificateFromEnvironment(
		bootstrapToken, c.cfg.DeviceID, c.cfg.DeviceToken, csrPEM,
	)
	if err != nil {
		return fmt.Errorf("request endpoint certificate over authenticated NATS bootstrap: %w", err)
	}
	crlPath, err := endpointDeviceServerCRLPath(c.configPath)
	if err != nil {
		return fmt.Errorf("resolve protected Server CRL path: %w", err)
	}
	if err := installNATSBootstrapServerCRL(crlPath, result); err != nil {
		return fmt.Errorf("persist verified Server CRL from NATS certificate bootstrap: %w", err)
	}
	chainPEM := []byte(result.CertificateChain)
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, privateKeyPEM, chainPEM, time.Now().UTC()); err != nil {
		return fmt.Errorf("NATS-issued endpoint certificate does not match the local device identity: %w", err)
	}
	if err := writeProtectedIdentityFileExclusive(c.cfg.DeviceCertificateFile, chainPEM, maxEndpointDeviceCertificateBytes); err != nil {
		return fmt.Errorf("store NATS-issued endpoint certificate without replacement: %w", err)
	}
	if err := syncIdentityDirectory(filepath.Dir(c.cfg.DeviceCertificateFile)); err != nil {
		_ = os.Remove(c.cfg.DeviceCertificateFile)
		return err
	}
	fmt.Fprintln(os.Stderr, "Euryphos endpoint certificate issued over NATS and stored")
	return nil
}

// resumeNATSBootstrapCertificate resumes an interrupted NATS device certificate bootstrap.
func (c *Client) resumeNATSBootstrapCertificate(configPath string) error {
	if c == nil || !c.natsBootstrapEnrollment || configPath == "" ||
		c.cfg.DeviceID == "" || c.cfg.DeviceToken == "" {
		return errors.New("existing device credentials and NATS bootstrap mode are required to resume certificate issuance")
	}
	bootstrapToken := c.cfg.bootstrapToken
	c.cfg.bootstrapToken = ""
	defer func() { bootstrapToken = "" }()
	if runtime.GOOS != "linux" {
		return errors.New("NATS certificate recovery currently requires Linux protected endpoint identity storage")
	}
	if err := ensureEndpointDeviceIdentity(configPath, &c.cfg); err != nil {
		return fmt.Errorf("validate or prepare the saved endpoint identity: %w", err)
	}
	if err := saveConfig(configPath, c.cfg); err != nil {
		return fmt.Errorf("persist endpoint identity paths before NATS certificate recovery: %w", err)
	}

	// Recovery is idempotent after certificate publication. Validate the
	// existing key/certificate pair and return without requiring or reusing
	// the shared bootstrap credential.
	privateKeyPEM, hasKey, err := inspectProtectedIdentityFile(c.cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
	if err != nil || !hasKey {
		return errors.New("saved endpoint private key is unavailable or invalid during NATS certificate recovery")
	}
	certificatePEM, hasCertificate, err := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
	if err != nil {
		return fmt.Errorf("inspect saved endpoint certificate during NATS recovery: %w", err)
	}
	if hasCertificate {
		if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, privateKeyPEM, certificatePEM, time.Now().UTC()); err != nil {
			return fmt.Errorf("saved endpoint certificate failed validation during NATS recovery: %w", err)
		}
		return nil
	}

	if err := validateAgentNATSBootstrapCredential(bootstrapToken); err != nil {
		return errors.New("a valid temporary EURYPHOS_AGENT_BOOTSTRAP_TOKEN is required to resume NATS certificate issuance")
	}
	return c.ensureNATSBootstrapDeviceCertificate(bootstrapToken)
}
