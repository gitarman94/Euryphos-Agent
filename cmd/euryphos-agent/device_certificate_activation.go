package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	endpointDeviceRotationPreviousKeySuffix  = "-device-previous-key.pem"
	endpointDeviceRotationPreviousCertSuffix = "-device-previous-cert-chain.pem"
	endpointDeviceRotationNATSReconnectLimit = 30 * time.Second
)

type endpointDeviceCertificateRotationAPIResponse struct {
	Status            string `json:"status"`
	DeviceID          string `json:"device_id"`
	RotationID        string `json:"rotation_id"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	RollbackDeadline  string `json:"rollback_deadline"`
	Idempotent        bool   `json:"idempotent"`
}

func endpointDeviceCertificateRotationBackupPaths(configPath string) (string, string, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", "", errors.New("Agent configuration path is required for certificate rotation backups")
	}
	absolute, err := filepath.Abs(configPath)
	if err != nil {
		return "", "", fmt.Errorf("resolve Agent configuration path for rotation backups: %w", err)
	}
	base := strings.TrimSuffix(filepath.Base(absolute), filepath.Ext(absolute))
	if base == "" || base == "." {
		return "", "", errors.New("Agent configuration filename is invalid for certificate rotation backups")
	}
	dir := filepath.Dir(absolute)
	if err := validatePrivateIdentityDirectory(dir); err != nil {
		return "", "", err
	}
	return filepath.Join(dir, base+endpointDeviceRotationPreviousKeySuffix),
		filepath.Join(dir, base+endpointDeviceRotationPreviousCertSuffix), nil
}

// writeProtectedIdentityFileAtomicReplace replaces a protected identity file atomically.
func writeProtectedIdentityFileAtomicReplace(path string, data []byte, maxBytes int) error {
	if len(data) == 0 || len(data) > maxBytes {
		return errors.New("replacement endpoint identity data is empty or oversized")
	}
	dir := filepath.Dir(path)
	if err := validatePrivateIdentityDirectory(dir); err != nil {
		return err
	}
	if _, exists, err := inspectProtectedIdentityFile(path, int64(maxBytes)); err != nil {
		return fmt.Errorf("inspect identity file before atomic replacement: %w", err)
	} else if !exists {
		return errors.New("active endpoint identity file is missing before atomic replacement")
	}
	temporary, err := os.CreateTemp(dir, "."+filepath.Base(path)+".replace-*")
	if err != nil {
		return fmt.Errorf("create atomic identity replacement: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect atomic identity replacement: %w", err)
	}
	written, err := temporary.Write(data)
	if err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write atomic identity replacement: %w", err)
	}
	if written != len(data) {
		_ = temporary.Close()
		return errors.New("atomic identity replacement write was incomplete")
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync atomic identity replacement: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close atomic identity replacement: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("atomically replace protected endpoint identity file: %w", err)
	}
	return syncIdentityDirectory(dir)
}

func (c *Client) saveEndpointDeviceRotationMetadata(metadata endpointDeviceCertificateRenewalMetadata) error {
	_, _, _, metadataPath, err := endpointDeviceCertificateRenewalPaths(c.configPath)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("encode endpoint certificate rotation metadata: %w", err)
	}
	return writeProtectedIdentityFileAtomicReplace(metadataPath, encoded, maxEndpointDeviceRenewalMetadataBytes)
}

func (c *Client) endpointDeviceRotationHTTPClient(config Config) (*http.Client, error) {
	if c.deviceCertificateRotationHTTPClient != nil {
		return c.deviceCertificateRotationHTTPClient(config)
	}
	crlPath, err := endpointDeviceServerCRLPath(c.configPath)
	if err != nil {
		return nil, err
	}
	return newDeviceMTLSHTTPClientWithCRL(config, crlPath)
}

// requestEndpointDeviceCertificateRotation uses only the certificate/key paths in config.
func (c *Client) requestEndpointDeviceCertificateRotation(
	ctx context.Context, config Config, operation, rotationID, reason string,
) (endpointDeviceCertificateRotationAPIResponse, error) {
	var result endpointDeviceCertificateRotationAPIResponse
	if c == nil || ctx == nil || config.DeviceID == "" ||
		!validEndpointCertificateRotationID(rotationID) {
		return result, errors.New("endpoint certificate rotation request is incomplete")
	}
	if operation == "activation" {
		return c.requestEndpointDeviceCertificateActivationNATS(ctx, config, rotationID)
	}
	if operation != "rollback" && operation != "finalize" {
		return result, errors.New("unsupported endpoint certificate rotation operation")
	}
	if config.AgentAPIURL == "" {
		return result, errors.New("endpoint certificate rollback/finalization requires its transitional device-mTLS API origin")
	}
	client, err := c.endpointDeviceRotationHTTPClient(config)
	if err != nil {
		return result, fmt.Errorf("initialize isolated mTLS rotation transport: %w", err)
	}
	if transport, ok := client.Transport.(*http.Transport); ok {
		defer transport.CloseIdleConnections()
	}
	body, err := json.Marshal(map[string]string{"rotation_id": rotationID, "reason": reason})
	if err != nil {
		return result, err
	}
	path := "/api/v1/devices/" + url.PathEscape(config.DeviceID) + "/identity/certificate/" + operation
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(config.AgentAPIURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return result, fmt.Errorf("create endpoint certificate %s request: %w", operation, err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return result, fmt.Errorf("send endpoint certificate %s request over mTLS: %w", operation, err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var failure struct { Code string `json:"error"` }
		_ = json.NewDecoder(response.Body).Decode(&failure)
		return result, &HTTPStatusError{StatusCode: response.StatusCode, Path: path, Code: failure.Code}
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return result, fmt.Errorf("decode endpoint certificate %s response: %w", operation, err)
	}
	if result.Status == "" || result.DeviceID != config.DeviceID || result.RotationID != rotationID {
		return result, fmt.Errorf("Server returned an incomplete or mismatched certificate %s response", operation)
	}
	return result, nil
}

func (c *Client) ensureEndpointDeviceRotationBackups(metadata endpointDeviceCertificateRenewalMetadata) ([]byte, []byte, error) {
	backupKeyPath, backupChainPath, err := endpointDeviceCertificateRotationBackupPaths(c.configPath)
	if err != nil {
		return nil, nil, err
	}
	activeKey, hasActiveKey, err := inspectProtectedIdentityFile(c.cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
	if err != nil || !hasActiveKey {
		return nil, nil, errors.New("active endpoint private key is unavailable for rotation backup")
	}
	activeChain, hasActiveChain, err := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
	if err != nil || !hasActiveChain {
		return nil, nil, errors.New("active endpoint certificate is unavailable for rotation backup")
	}
	backupKey, hasBackupKey, err := inspectProtectedIdentityFile(backupKeyPath, maxDevicePrivateKeyBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("inspect previous endpoint private-key backup: %w", err)
	}
	backupChain, hasBackupChain, err := inspectProtectedIdentityFile(backupChainPath, maxEndpointDeviceCertificateBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("inspect previous endpoint certificate backup: %w", err)
	}
	if !hasBackupKey || !hasBackupChain {
		activeLeaf, parseErr := parseEndpointDeviceCertificateLeaf(activeChain)
		if parseErr != nil || !strings.EqualFold(endpointCertificateFingerprint(activeLeaf), metadata.PreviousFingerprintSHA256) {
			return nil, nil, errors.New("rotation backup is incomplete and active identity is no longer the previous certificate")
		}
		if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, activeKey, activeChain, time.Now().UTC()); err != nil {
			return nil, nil, fmt.Errorf("validate previous active identity while completing backup: %w", err)
		}
		if hasBackupKey && !bytes.Equal(backupKey, activeKey) {
			return nil, nil, errors.New("existing previous private-key backup differs from the active prior identity")
		}
		if hasBackupChain && !bytes.Equal(backupChain, activeChain) {
			return nil, nil, errors.New("existing previous certificate backup differs from the active prior identity")
		}
		if !hasBackupKey {
			if err := writeProtectedIdentityFileAtomicExclusive(backupKeyPath, activeKey, maxDevicePrivateKeyBytes); err != nil {
				return nil, nil, err
			}
			backupKey = activeKey
		}
		if !hasBackupChain {
			if err := writeProtectedIdentityFileAtomicExclusive(backupChainPath, activeChain, maxEndpointDeviceCertificateBytes); err != nil {
				return nil, nil, err
			}
			backupChain = activeChain
		}
	}
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, backupKey, backupChain, time.Now().UTC()); err != nil {
		return nil, nil, fmt.Errorf("validate protected previous endpoint identity backup: %w", err)
	}
	previousLeaf, err := parseEndpointDeviceCertificateLeaf(backupChain)
	if err != nil || !strings.EqualFold(endpointCertificateFingerprint(previousLeaf), metadata.PreviousFingerprintSHA256) {
		return nil, nil, errors.New("protected previous endpoint certificate backup does not match the rotation journal")
	}
	return backupKey, backupChain, nil
}

func (c *Client) installEndpointDeviceReplacementIdentity(stagedKey, stagedChain []byte, metadata endpointDeviceCertificateRenewalMetadata) error {
	if _, _, err := c.ensureEndpointDeviceRotationBackups(metadata); err != nil {
		return err
	}
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, stagedKey, stagedChain, time.Now().UTC()); err != nil {
		return fmt.Errorf("validate staged identity before local cutover: %w", err)
	}
	if _, hasKey, err := inspectProtectedIdentityFile(c.cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes); err != nil || !hasKey {
		return errors.New("active endpoint private key is unavailable during local cutover")
	}
	if _, hasChain, err := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes); err != nil || !hasChain {
		return errors.New("active endpoint certificate is unavailable during local cutover")
	}
	// The two-file swap is recoverable because both previous files were saved
	// first. Repeating either rename after a crash is safe and idempotent.
	if err := writeProtectedIdentityFileAtomicReplace(c.cfg.DevicePrivateKeyFile, stagedKey, maxDevicePrivateKeyBytes); err != nil {
		return fmt.Errorf("install replacement endpoint private key: %w", err)
	}
	if err := writeProtectedIdentityFileAtomicReplace(c.cfg.DeviceCertificateFile, stagedChain, maxEndpointDeviceCertificateBytes); err != nil {
		return fmt.Errorf("install replacement endpoint certificate: %w", err)
	}
	installedKey, _, err := inspectProtectedIdentityFile(c.cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
	if err != nil {
		return err
	}
	installedChain, _, err := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
	if err != nil {
		return err
	}
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, installedKey, installedChain, time.Now().UTC()); err != nil {
		return fmt.Errorf("validate installed replacement endpoint identity: %w", err)
	}
	if c.agentHTTP != nil {
		if transport, ok := c.agentHTTP.Transport.(*http.Transport); ok { transport.CloseIdleConnections() }
	}
	if c.agentCRLHTTP != nil {
		if transport, ok := c.agentCRLHTTP.Transport.(*http.Transport); ok { transport.CloseIdleConnections() }
	}
	return nil
}

func (c *Client) waitForEndpointDeviceRotationNATS(ctx context.Context) error {
	if c.deviceCertificateRotationNATSCheck != nil {
		return c.deviceCertificateRotationNATSCheck(ctx)
	}
	if c.natsRuntime == nil {
		return errors.New("Agent NATS runtime is not configured; endpoint certificate rotation cannot be finalized")
	}
	waitCtx, cancel := context.WithTimeout(ctx, endpointDeviceRotationNATSReconnectLimit)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for c.natsRuntime.Ready() {
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("Agent NATS session did not close before rollback reconnect: %w", waitCtx.Err())
		case <-ticker.C:
		}
	}
	if err := c.natsRuntime.WaitReady(waitCtx); err != nil {
		return fmt.Errorf("Agent NATS did not reconnect with the selected device identity: %w", err)
	}
	return nil
}

func (c *Client) checkEndpointDeviceRotationNATS(ctx context.Context) error {
	if c.deviceCertificateRotationNATSCheck == nil && c.natsRuntime == nil {
		return errors.New("Agent NATS runtime is not configured; endpoint certificate rotation cannot be finalized")
	}
	if c.deviceCertificateRotationNATSCheck == nil && c.natsRuntime != nil {
		c.natsRuntime.reconnectForCRLUpdate()
		waitCtx, cancel := context.WithTimeout(ctx, endpointDeviceRotationNATSReconnectLimit)
		defer cancel()
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for c.natsRuntime.Ready() {
			select {
			case <-waitCtx.Done():
				return fmt.Errorf("Agent NATS session did not close for certificate cutover: %w", waitCtx.Err())
			case <-ticker.C:
			}
		}
		if err := c.natsRuntime.WaitReady(waitCtx); err != nil {
			return fmt.Errorf("Agent NATS did not reconnect with the replacement device certificate: %w", err)
		}
		return nil
	}
	return c.waitForEndpointDeviceRotationNATS(ctx)
}

func (c *Client) restoreEndpointDevicePreviousIdentity(metadata endpointDeviceCertificateRenewalMetadata) error {
	backupKeyPath, backupChainPath, err := endpointDeviceCertificateRotationBackupPaths(c.configPath)
	if err != nil {
		return err
	}
	backupKey, hasKey, err := inspectProtectedIdentityFile(backupKeyPath, maxDevicePrivateKeyBytes)
	if err != nil { return err }
	backupChain, hasChain, err := inspectProtectedIdentityFile(backupChainPath, maxEndpointDeviceCertificateBytes)
	if err != nil { return err }
	if !hasKey || !hasChain {
		// A crash may occur after the previous pair was restored and its
		// backups retired but before the rollback journal was removed.
		currentKey, hasCurrentKey, keyErr := inspectProtectedIdentityFile(c.cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
		currentChain, hasCurrentChain, chainErr := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
		if keyErr == nil && chainErr == nil && hasCurrentKey && hasCurrentChain &&
			validateEndpointDeviceCertificate(c.cfg.DeviceID, currentKey, currentChain, time.Now().UTC()) == nil {
			currentLeaf, parseErr := parseEndpointDeviceCertificateLeaf(currentChain)
			if parseErr == nil && strings.EqualFold(endpointCertificateFingerprint(currentLeaf), metadata.PreviousFingerprintSHA256) {
				return nil
			}
		}
		return errors.New("previous endpoint identity backup is unavailable for rollback")
	}
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, backupKey, backupChain, time.Now().UTC()); err != nil {
		return fmt.Errorf("previous endpoint identity backup failed validation: %w", err)
	}
	leaf, err := parseEndpointDeviceCertificateLeaf(backupChain)
	if err != nil || !strings.EqualFold(endpointCertificateFingerprint(leaf), metadata.PreviousFingerprintSHA256) {
		return errors.New("previous endpoint identity backup does not match the rotation metadata")
	}
	if err := writeProtectedIdentityFileAtomicReplace(c.cfg.DevicePrivateKeyFile, backupKey, maxDevicePrivateKeyBytes); err != nil {
		return fmt.Errorf("restore previous endpoint private key: %w", err)
	}
	if err := writeProtectedIdentityFileAtomicReplace(c.cfg.DeviceCertificateFile, backupChain, maxEndpointDeviceCertificateBytes); err != nil {
		return fmt.Errorf("restore previous endpoint certificate: %w", err)
	}
	if c.agentHTTP != nil {
		if transport, ok := c.agentHTTP.Transport.(*http.Transport); ok { transport.CloseIdleConnections() }
	}
	if c.agentCRLHTTP != nil {
		if transport, ok := c.agentCRLHTTP.Transport.(*http.Transport); ok { transport.CloseIdleConnections() }
	}
	return nil
}

func (c *Client) cleanupEndpointDeviceRotationFiles() error {
	keyPath, csrPath, chainPath, metadataPath, err := endpointDeviceCertificateRenewalPaths(c.configPath)
	if err != nil {
		return err
	}
	backupKeyPath, backupChainPath, err := endpointDeviceCertificateRotationBackupPaths(c.configPath)
	if err != nil {
		return err
	}
	// Keep the journal until all disposable key material is retired. If a
	// rollback cleanup is interrupted, restoreEndpointDevicePreviousIdentity
	// recognizes the already-restored prior pair and safely resumes.
	for _, path := range []string{keyPath, csrPath, chainPath, backupKeyPath, backupChainPath, metadataPath} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove retired endpoint certificate rotation file %s: %w", filepath.Base(path), err)
		}
	}
	return syncIdentityDirectory(filepath.Dir(keyPath))
}

func (c *Client) rollbackEndpointDeviceCertificateRotation(ctx context.Context, metadata *endpointDeviceCertificateRenewalMetadata, reason string) error {
	metadata.ActivationState = "rolling_back"
	if err := c.saveEndpointDeviceRotationMetadata(*metadata); err != nil {
		return err
	}
	if err := c.restoreEndpointDevicePreviousIdentity(*metadata); err != nil {
		return err
	}
	// Close the candidate-authenticated session before switching the Server
	// record back. The broker will retry with the restored key after rollback.
	if c.natsRuntime != nil {
		c.natsRuntime.reconnectForCRLUpdate()
	}
	rollbackResponse, rollbackErr := c.requestEndpointDeviceCertificateRotation(ctx, c.cfg, "rollback", metadata.RotationID, reason)
	if rollbackErr != nil {
		return fmt.Errorf("Server rollback request failed: %w", rollbackErr)
	}
	if rollbackResponse.Status != "rolled_back" {
		return fmt.Errorf("Server returned unsupported certificate rollback status %q", rollbackResponse.Status)
	}
	natsErr := c.waitForEndpointDeviceRotationNATS(ctx)
	if err := c.cleanupEndpointDeviceRotationFiles(); err != nil {
		return fmt.Errorf("Server rollback succeeded but rotation-file cleanup failed: %w", err)
	}
	if natsErr != nil {
		return fmt.Errorf("endpoint identity was rolled back but the previous NATS identity is not connected: %w", natsErr)
	}
	return nil
}

// reconcileEndpointDeviceCertificateRotation resumes a persisted rotation at
// each Agent cycle. Local key files are switched only after server-side
// proof-of-possession succeeds.
func (c *Client) reconcileEndpointDeviceCertificateRotation(ctx context.Context) error {
	if runtime.GOOS != "linux" || c == nil || ctx == nil || c.configPath == "" ||
		c.cfg.AgentAPIURL == "" || c.cfg.DevicePrivateKeyFile == "" || c.cfg.DeviceCertificateFile == "" {
		return nil
	}
	keyPath, csrPath, chainPath, metadataPath, err := endpointDeviceCertificateRenewalPaths(c.configPath)
	if err != nil {
		return err
	}
	metadataBytes, hasMetadata, err := inspectProtectedIdentityFile(metadataPath, maxEndpointDeviceRenewalMetadataBytes)
	if err != nil {
		return fmt.Errorf("inspect endpoint rotation journal: %w", err)
	}
	if !hasMetadata {
		backupKeyPath, backupChainPath, pathErr := endpointDeviceCertificateRotationBackupPaths(c.configPath)
		if pathErr != nil { return pathErr }
		for _, path := range []string{backupKeyPath, backupChainPath} {
			if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
				return fmt.Errorf("remove orphaned endpoint identity backup %s: %w", filepath.Base(path), removeErr)
			}
		}
		return nil
	}
	stagedKey, hasKey, err := inspectProtectedIdentityFile(keyPath, maxDevicePrivateKeyBytes)
	if err != nil || !hasKey {
		return errors.New("endpoint certificate rotation journal exists without its staged private key")
	}
	stagedCSR, hasCSR, err := inspectProtectedIdentityFile(csrPath, maxDeviceCSRBytes)
	if err != nil || !hasCSR {
		return errors.New("endpoint certificate rotation journal exists without its staged CSR")
	}
	stagedChain, hasChain, err := inspectProtectedIdentityFile(chainPath, maxEndpointDeviceCertificateBytes)
	if err != nil || !hasChain {
		return errors.New("endpoint certificate rotation journal exists without its staged certificate chain")
	}
	var metadata endpointDeviceCertificateRenewalMetadata
	if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
		return fmt.Errorf("decode endpoint certificate rotation journal: %w", err)
	}
	if metadata.Version != endpointDeviceRenewalVersion || metadata.DeviceID != c.cfg.DeviceID ||
		!validEndpointCertificateRotationID(metadata.RotationID) {
		return errors.New("endpoint certificate rotation journal identity is invalid")
	}
	if metadata.ActivationState == "finalized" {
		return c.cleanupEndpointDeviceRotationFiles()
	}
	if metadata.ActivationState == "rolling_back" {
		return c.rollbackEndpointDeviceCertificateRotation(ctx, &metadata, "resume interrupted endpoint certificate rollback")
	}
	if err := validateEndpointDeviceCSR(c.cfg.DeviceID, stagedKey, stagedCSR); err != nil {
		return fmt.Errorf("validate persisted replacement key and CSR: %w", err)
	}
	csrDigest := sha256.Sum256(stagedCSR)
	if !strings.EqualFold(metadata.CSRHash, hex.EncodeToString(csrDigest[:])) {
		return errors.New("endpoint certificate rotation journal CSR fingerprint does not match its protected CSR")
	}
	if err := validateEndpointDeviceCertificate(c.cfg.DeviceID, stagedKey, stagedChain, time.Now().UTC()); err != nil {
		return fmt.Errorf("validate persisted replacement certificate and key: %w", err)
	}
	stagedLeaf, err := parseEndpointDeviceCertificateLeaf(stagedChain)
	if err != nil {
		return err
	}
	if metadata.PreviousExpiresAt == "" {
		previousChain := []byte(nil)
		if backupKeyPath, backupChainPath, pathErr := endpointDeviceCertificateRotationBackupPaths(c.configPath); pathErr == nil {
			if candidate, exists, readErr := inspectProtectedIdentityFile(backupChainPath, maxEndpointDeviceCertificateBytes); readErr == nil && exists {
				previousChain = candidate
			} else if readErr != nil {
				return readErr
			}
			_ = backupKeyPath
		}
		if len(previousChain) == 0 {
			candidate, exists, readErr := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
			if readErr != nil { return readErr }
			if exists { previousChain = candidate }
		}
		previousLeaf, parseErr := parseEndpointDeviceCertificateLeaf(previousChain)
		if parseErr != nil || !strings.EqualFold(endpointCertificateFingerprint(previousLeaf), metadata.PreviousFingerprintSHA256) {
			return errors.New("cannot recover previous-certificate expiry from the active or backed-up identity")
		}
		metadata.PreviousExpiresAt = previousLeaf.NotAfter.Format(time.RFC3339Nano)
		if err := c.saveEndpointDeviceRotationMetadata(metadata); err != nil {
			return fmt.Errorf("upgrade legacy endpoint rotation journal: %w", err)
		}
	}
	previousExpiry, err := time.Parse(time.RFC3339Nano, metadata.PreviousExpiresAt)
	if err != nil || !stagedLeaf.NotAfter.After(previousExpiry) {
		return errors.New("endpoint certificate rotation journal has invalid previous-certificate expiry metadata")
	}
	issuedAt, issuedErr := time.Parse(time.RFC3339Nano, metadata.IssuedAt)
	expiresAt, expiresErr := time.Parse(time.RFC3339Nano, metadata.ExpiresAt)
	if issuedErr != nil || expiresErr != nil || !issuedAt.Equal(stagedLeaf.NotBefore) ||
		!expiresAt.Equal(stagedLeaf.NotAfter) ||
		!strings.EqualFold(endpointCertificateFingerprint(stagedLeaf), metadata.FingerprintSHA256) ||
		!strings.EqualFold(stagedLeaf.SerialNumber.Text(16), metadata.SerialNumber) {
		return errors.New("endpoint certificate rotation journal does not match the staged certificate")
	}
	if metadata.ActivationState == "" || metadata.ActivationState == "staged" {
		var refreshErr error
		if c.serverCRLRefreshOverride != nil {
			refreshErr = c.serverCRLRefreshOverride(ctx)
		} else {
			refreshErr = c.refreshServerCertificateRevocationList(ctx)
		}
		if refreshErr != nil {
			return fmt.Errorf("refresh signed Server CRL before replacement proof-of-possession: %w", refreshErr)
		}
		stagedConfig := c.cfg
		stagedConfig.DevicePrivateKeyFile = keyPath
		stagedConfig.DeviceCertificateFile = chainPath
		response, err := c.requestEndpointDeviceCertificateRotation(ctx, stagedConfig, "activation", metadata.RotationID, "")
		if err != nil {
			return fmt.Errorf("prove staged endpoint private-key possession to the Server: %w", err)
		}
		if response.Status != "activated" || !strings.EqualFold(response.FingerprintSHA256, metadata.FingerprintSHA256) {
			return errors.New("Server activation response does not match the staged endpoint certificate")
		}
		deadline, err := time.Parse(time.RFC3339Nano, response.RollbackDeadline)
		if err != nil || deadline.IsZero() {
			return errors.New("Server activation response contains an invalid rollback deadline")
		}
		metadata.ActivationState = "server_activated"
		metadata.RollbackDeadline = deadline.Format(time.RFC3339Nano)
		if err := c.saveEndpointDeviceRotationMetadata(metadata); err != nil {
			return fmt.Errorf("persist Server-activated certificate rotation before local cutover: %w", err)
		}
	}
	if metadata.ActivationState == "server_activated" {
		if err := c.installEndpointDeviceReplacementIdentity(stagedKey, stagedChain, metadata); err != nil {
			return fmt.Errorf("install Server-activated endpoint identity: %w", err)
		}
		metadata.ActivationState = "local_installed"
		if err := c.saveEndpointDeviceRotationMetadata(metadata); err != nil {
			return fmt.Errorf("persist local endpoint identity cutover: %w", err)
		}
	}
	if metadata.ActivationState == "local_installed" {
		if err := c.checkEndpointDeviceRotationNATS(ctx); err != nil {
			rollbackErr := c.rollbackEndpointDeviceCertificateRotation(ctx, &metadata,
				"replacement endpoint certificate could not establish NATS connectivity")
			if rollbackErr != nil {
				return fmt.Errorf("replacement NATS verification failed: %v; rollback failed: %w", err, rollbackErr)
			}
			return fmt.Errorf("replacement NATS verification failed; previous identity restored: %w", err)
		}
		metadata.ActivationState = "nats_verified"
		if err := c.saveEndpointDeviceRotationMetadata(metadata); err != nil {
			return fmt.Errorf("persist replacement NATS verification: %w", err)
		}
	}
	if metadata.ActivationState != "nats_verified" {
		return fmt.Errorf("unsupported endpoint certificate rotation state %q", metadata.ActivationState)
	}
	if c.natsRuntime != nil && !c.natsRuntime.Ready() {
		if err := c.checkEndpointDeviceRotationNATS(ctx); err != nil {
			return fmt.Errorf("replacement identity is installed but NATS readiness is temporarily lost: %w", err)
		}
	}
	response, err := c.requestEndpointDeviceCertificateRotation(ctx, c.cfg, "finalize", metadata.RotationID, "")
	if err != nil {
		return fmt.Errorf("replacement HTTPS/NATS identity is active; Server finalization will retry: %w", err)
	}
	if response.Status != "finalized" {
		return fmt.Errorf("Server returned unsupported certificate finalization status %q", response.Status)
	}
	metadata.ActivationState = "finalized"
	if err := c.saveEndpointDeviceRotationMetadata(metadata); err != nil {
		return fmt.Errorf("Server finalized certificate rotation but local completion journal failed: %w", err)
	}
	return c.cleanupEndpointDeviceRotationFiles()
}
