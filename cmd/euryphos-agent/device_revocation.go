package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxEndpointDeviceServerCRLBytes = 1 << 20
	endpointDeviceServerCRLRefreshInterval = 2 * time.Second
	endpointDeviceServerCRLProtocolVersion = 1
)

type endpointDeviceServerCRLResponse struct {
	ProtocolVersion int       `json:"protocol_version"`
	Status          string    `json:"status"`
	IssuerCertificatePEM string `json:"issuer_certificate_pem"`
	CRLPEM          string    `json:"crl_pem"`
	Number          string    `json:"number"`
	ThisUpdate      time.Time `json:"this_update"`
	NextUpdate      time.Time `json:"next_update"`
	RevokedCount    int       `json:"revoked_count"`
}

// endpointDeviceServerCRLPath returns the local path used to store the Server CRL.
func endpointDeviceServerCRLPath(configPath string) (string, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", errors.New("Agent configuration path is required for protected Server CRL storage")
	}
	absolute, err := filepath.Abs(configPath)
	if err != nil {
		return "", fmt.Errorf("resolve Agent configuration path for Server CRL: %w", err)
	}
	dir := filepath.Dir(absolute)
	if err := validatePrivateIdentityDirectory(dir); err != nil {
		return "", fmt.Errorf("validate protected Server CRL directory: %w", err)
	}
	base := strings.TrimSuffix(filepath.Base(absolute), filepath.Ext(absolute))
	if base == "" || base == "." {
		return "", errors.New("Agent configuration filename is invalid for Server CRL storage")
	}
	return filepath.Join(dir, base+"-server-crl.pem"), nil
}

type endpointDeviceServerCRLMetadata struct {
	Number      *big.Int
	ThisUpdate  time.Time
	NextUpdate  time.Time
	RevokedCount int
}

// inspectEndpointDeviceServerCRL validates the Server CRL signature, issuer and freshness.
func inspectEndpointDeviceServerCRL(crlPEM []byte, issuer *x509.Certificate, now time.Time, allowExpired bool) (*x509.RevocationList, endpointDeviceServerCRLMetadata, error) {
	var metadata endpointDeviceServerCRLMetadata
	if issuer == nil || now.IsZero() || len(crlPEM) == 0 || len(crlPEM) > maxEndpointDeviceServerCRLBytes {
		return nil, metadata, errors.New("Server CRL, issuer certificate and validation time are required")
	}
	if !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, metadata, errors.New("Server CRL issuer is not a CA authorized to sign CRLs")
	}
	block, rest := pem.Decode(crlPEM)
	if block == nil || block.Type != "X509 CRL" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, metadata, errors.New("Server CRL PEM is malformed or contains trailing data")
	}
	revocationList, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, metadata, fmt.Errorf("parse Server CRL: %w", err)
	}
	if revocationList.Issuer.String() != issuer.Subject.String() ||
		revocationList.CheckSignatureFrom(issuer) != nil {
		return nil, metadata, errors.New("Server CRL issuer or signature does not match the verified TLS issuer")
	}
	if revocationList.Number == nil || revocationList.Number.Sign() <= 0 ||
		len(revocationList.Number.Bytes()) > 20 {
		return nil, metadata, errors.New("Server CRL number is invalid")
	}
	if revocationList.ThisUpdate.IsZero() || revocationList.NextUpdate.IsZero() ||
		revocationList.ThisUpdate.After(now.Add(5*time.Minute)) ||
		!revocationList.NextUpdate.After(revocationList.ThisUpdate) ||
		revocationList.NextUpdate.Sub(revocationList.ThisUpdate) > 30*24*time.Hour {
		return nil, metadata, errors.New("Server CRL validity interval is invalid")
	}
	if !allowExpired && !revocationList.NextUpdate.After(now) {
		return nil, metadata, errors.New("Server CRL is stale or expired")
	}
	if len(revocationList.RevokedCertificateEntries) > 4096 {
		return nil, metadata, errors.New("Server CRL exceeds the revoked-entry limit")
	}
	if len(issuer.SubjectKeyId) > 0 && len(revocationList.AuthorityKeyId) > 0 &&
		!bytes.Equal(issuer.SubjectKeyId, revocationList.AuthorityKeyId) {
		return nil, metadata, errors.New("Server CRL authority key identifier does not match its issuer")
	}
	seen := make(map[string]struct{}, len(revocationList.RevokedCertificateEntries))
	for _, entry := range revocationList.RevokedCertificateEntries {
		if entry.SerialNumber == nil || entry.SerialNumber.Sign() <= 0 || len(entry.SerialNumber.Bytes()) > 20 {
			return nil, metadata, errors.New("Server CRL contains an invalid revoked serial number")
		}
		serial := entry.SerialNumber.Text(16)
		if _, ok := seen[serial]; ok {
			return nil, metadata, errors.New("Server CRL contains duplicate revoked serial numbers")
		}
		seen[serial] = struct{}{}
	}
	metadata = endpointDeviceServerCRLMetadata{
		Number: new(big.Int).Set(revocationList.Number),
		ThisUpdate: revocationList.ThisUpdate.UTC(),
		NextUpdate: revocationList.NextUpdate.UTC(),
		RevokedCount: len(revocationList.RevokedCertificateEntries),
	}
	return revocationList, metadata, nil
}

// parseEndpointDeviceServerCRLIssuer parses the issuing certificate supplied with the Server CRL.
func parseEndpointDeviceServerCRLIssuer(issuerPEM []byte) (*x509.Certificate, error) {
	if len(issuerPEM) == 0 || len(issuerPEM) > 128<<10 {
		return nil, errors.New("Server CRL issuer certificate is empty or oversized")
	}
	block, rest := pem.Decode(issuerPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("Server CRL issuer certificate PEM is malformed")
	}
	issuer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse Server CRL issuer certificate: %w", err)
	}
	return issuer, nil
}

// validateEndpointDeviceServerCRLForTLS checks the TLS peer against the locally verified Server CRL.
func validateEndpointDeviceServerCRLForTLS(state tls.ConnectionState, crlPath string, now time.Time) error {
	if crlPath == "" || len(state.PeerCertificates) < 2 ||
		len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) < 2 {
		return errors.New("verified Server TLS chain and protected CRL path are required")
	}
	leaf, issuer := state.PeerCertificates[0], state.PeerCertificates[1]
	if leaf == nil || issuer == nil || leaf.IsCA ||
		!bytes.Equal(leaf.Raw, state.VerifiedChains[0][0].Raw) ||
		!bytes.Equal(issuer.Raw, state.VerifiedChains[0][1].Raw) {
		return errors.New("Server TLS peer chain differs from its standard verified chain")
	}
	crlPEM, exists, err := inspectProtectedIdentityFile(crlPath, maxEndpointDeviceServerCRLBytes)
	if err != nil {
		return fmt.Errorf("inspect protected Server CRL: %w", err)
	}
	if !exists {
		return errors.New("protected Server CRL has not been provisioned")
	}
	revocationList, _, err := inspectEndpointDeviceServerCRL(crlPEM, issuer, now, false)
	if err != nil {
		return err
	}
	if leaf.CheckSignatureFrom(issuer) != nil {
		return errors.New("Server TLS leaf is not directly issued by the CRL issuer")
	}
	for _, entry := range revocationList.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return errors.New("Server TLS certificate has been revoked by the current CRL")
		}
	}
	return nil
}

// atomicReplaceEndpointDeviceServerCRL replaces the stored CRL without exposing a partial file.
func atomicReplaceEndpointDeviceServerCRL(path string, data []byte) error {
	if len(data) == 0 || len(data) > maxEndpointDeviceServerCRLBytes {
		return errors.New("Server CRL is empty or exceeds the allowed size")
	}
	dir := filepath.Dir(path)
	if err := validatePrivateIdentityDirectory(dir); err != nil {
		return err
	}
	if _, exists, err := inspectProtectedIdentityFile(path, maxEndpointDeviceServerCRLBytes); err != nil {
		return fmt.Errorf("inspect existing protected Server CRL before replacement: %w", err)
	} else if !exists {
		return writeProtectedIdentityFileExclusive(path, data, maxEndpointDeviceServerCRLBytes)
	}
	temporary, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary Server CRL file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect temporary Server CRL file: %w", err)
	}
	written, err := temporary.Write(data)
	if err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary Server CRL file: %w", err)
	}
	if written != len(data) {
		_ = temporary.Close()
		return errors.New("temporary Server CRL write was incomplete")
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary Server CRL file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary Server CRL file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("atomically replace protected Server CRL: %w", err)
	}
	return syncIdentityDirectory(dir)
}

// refreshServerCertificateRevocationList refreshes the Server CRL over authenticated device mTLS.
func (c *Client) refreshServerCertificateRevocationList(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return errors.New("device mTLS CRL enforcement is available only for the Linux file-backed identity")
	}
	if c == nil || ctx == nil || c.configPath == "" || c.cfg.AgentAPIURL == "" ||
		c.cfg.DeviceID == "" || c.cfg.DevicePrivateKeyFile == "" || c.cfg.DeviceCertificateFile == "" {
		return errors.New("device mTLS CRL refresh requires the Agent configuration and active device identity")
	}
	c.serverCRLMu.Lock()
	defer c.serverCRLMu.Unlock()
	now := time.Now().UTC()
	crlPath, err := endpointDeviceServerCRLPath(c.configPath)
	if err != nil {
		return err
	}
	if !c.lastServerCRLRefresh.IsZero() && now.Sub(c.lastServerCRLRefresh) < endpointDeviceServerCRLRefreshInterval {
		// The persisted CRL is still used at every TLS handshake; this short
		// poll interval only bounds how long it takes to learn of a newer list.
		if _, exists, inspectErr := inspectProtectedIdentityFile(crlPath, maxEndpointDeviceServerCRLBytes); inspectErr != nil {
			return inspectErr
		} else if exists {
			return nil
		}
	}

	if c.agentCRLHTTP == nil {
		// This isolated refresh transport uses normal TLS PKIX validation and
		// the active device certificate. The downloaded CRL is accepted only
		// after its signature and direct-issuer binding are verified below.
		refreshClient, err := newDeviceMTLSHTTPClient(c.cfg)
		if err != nil {
			return fmt.Errorf("initialize device-mTLS CRL refresh transport: %w", err)
		}
		if transport, ok := refreshClient.Transport.(*http.Transport); ok {
			transport.DisableKeepAlives = true
		}
		c.agentCRLHTTP = refreshClient
	}
	requestPath := "/api/v1/devices/" + url.PathEscape(c.cfg.DeviceID) + "/identity/revocation-list"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.cfg.AgentAPIURL, "/")+requestPath, nil)
	if err != nil {
		return fmt.Errorf("create Server CRL request: %w", err)
	}
	response, err := c.agentCRLHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("download signed Server CRL over device mTLS: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Server CRL endpoint returned HTTP %d", response.StatusCode)
	}
	if response.TLS == nil || len(response.TLS.PeerCertificates) < 2 ||
		len(response.TLS.VerifiedChains) == 0 || len(response.TLS.VerifiedChains[0]) < 2 {
		return errors.New("Server CRL download did not include a standard verified TLS issuer chain")
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, (maxEndpointDeviceServerCRLBytes*2)+(128<<10)))
	decoder.DisallowUnknownFields()
	var payload endpointDeviceServerCRLResponse
	if err := decoder.Decode(&payload); err != nil {
		return fmt.Errorf("decode signed Server CRL response: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("Server CRL response contains trailing JSON")
	}
	if payload.ProtocolVersion != endpointDeviceServerCRLProtocolVersion || payload.Status != "current" ||
		payload.Number == "" || payload.IssuerCertificatePEM == "" || payload.CRLPEM == "" {
		return errors.New("Server CRL response is incomplete or uses an unsupported protocol")
	}
	issuer, err := parseEndpointDeviceServerCRLIssuer([]byte(payload.IssuerCertificatePEM))
	if err != nil {
		return err
	}
	if !bytes.Equal(issuer.Raw, response.TLS.PeerCertificates[1].Raw) ||
		!bytes.Equal(issuer.Raw, response.TLS.VerifiedChains[0][1].Raw) {
		return errors.New("Server supplied a CRL issuer that differs from the verified TLS direct issuer")
	}
	crlPEM := []byte(payload.CRLPEM)
	_, metadata, err := inspectEndpointDeviceServerCRL(crlPEM, issuer, now, false)
	if err != nil {
		return fmt.Errorf("validate signed Server CRL: %w", err)
	}
	if !metadata.NextUpdate.After(now) || payload.Number != metadata.Number.String() ||
		!payload.ThisUpdate.Equal(metadata.ThisUpdate) || !payload.NextUpdate.Equal(metadata.NextUpdate) ||
		payload.RevokedCount != metadata.RevokedCount {
		return errors.New("Server CRL metadata does not match its signed contents or is stale")
	}
	existing, exists, err := inspectProtectedIdentityFile(crlPath, maxEndpointDeviceServerCRLBytes)
	if err != nil {
		return fmt.Errorf("inspect persisted Server CRL: %w", err)
	}
	changed := true
	if exists {
		_, oldMetadata, err := inspectEndpointDeviceServerCRL(existing, issuer, now, true)
		if err != nil {
			return fmt.Errorf("persisted Server CRL is malformed, untrusted or bound to another issuer; refusing replacement: %w", err)
		}
		switch metadata.Number.Cmp(oldMetadata.Number) {
		case -1:
			return errors.New("Server CRL number rolled back; refusing to replace the newer protected CRL")
		case 0:
			if !bytes.Equal(existing, crlPEM) {
				return errors.New("Server reused a CRL number for different signed contents; refusing replacement")
			}
			changed = false
		case 1:
			if err := atomicReplaceEndpointDeviceServerCRL(crlPath, crlPEM); err != nil {
				return err
			}
		}
	} else if err := writeProtectedIdentityFileExclusive(crlPath, crlPEM, maxEndpointDeviceServerCRLBytes); err != nil {
		return fmt.Errorf("persist initial protected Server CRL: %w", err)
	}
	if changed && c.agentHTTP != nil {
		if transport, ok := c.agentHTTP.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}
	if changed && c.natsRuntime != nil {
		c.natsRuntime.reconnectForCRLUpdate()
	}
	c.lastServerCRLRefresh = now
	return nil
}
