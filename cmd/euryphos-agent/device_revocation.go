package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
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

