package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// newBrokerTLSConfig implements the Euryphos broker trust model. Go's normal
// TLS verifier requires a DNS/IP ServerName, which is deliberately not part
// of the broker identity contract. InsecureSkipVerify is therefore paired
// with a mandatory VerifyConnection callback that performs full PKIX path,
// validity, ServerAuth EKU and exact SPIFFE URI verification. No connection
// can proceed when that callback cannot establish every check.
func newBrokerTLSConfig(trustedRootsPEM []byte, expectedBrokerURIs []string, brokerSNIName string, clientCertificatePEM, clientPrivateKeyPEM []byte) (*tls.Config, error) {
	// Copy caller-owned slices before validation and before capturing them in
	// the long-lived TLS callback. Later mutation must not expand broker trust.
	allowedBrokerURIs := append([]string(nil), expectedBrokerURIs...)
	roots, err := parseBrokerTrustRoots(trustedRootsPEM)
	if err != nil {
		return nil, err
	}
	if err := validateBrokerSPIFFEURIs(allowedBrokerURIs); err != nil {
		return nil, err
	}
	if err := validateBrokerSNIName(brokerSNIName); err != nil {
		return nil, err
	}
	if len(clientCertificatePEM) == 0 || len(clientPrivateKeyPEM) == 0 {
		return nil, errors.New("broker client certificate and private key are required")
	}
	// Keep the verifier's trust roots private from the mutable tls.Config
	// returned to the caller. RootCAs is exported and can be modified.
	verificationRoots := roots.Clone()
	clientCertificate, err := tls.X509KeyPair(clientCertificatePEM, clientPrivateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load broker client identity: %w", err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs: roots.Clone(),
		// ServerName sends the SNI routing name. Because InsecureSkipVerify
		// is paired with the mandatory verifier below, this name is not used
		// for DNS/IP certificate identity matching; the exact SPIFFE URI is
		// the broker identity contract.
		ServerName: brokerSNIName,
		Certificates: []tls.Certificate{clientCertificate},
		InsecureSkipVerify: true, // Verification is mandatory in VerifyConnection below.
		VerifyConnection: func(state tls.ConnectionState) error {
			return verifyBrokerServerCertificate(state.PeerCertificates, verificationRoots, allowedBrokerURIs, time.Now().UTC())
		},
	}, nil
}

// validateBrokerSNIName accepts a canonical DNS hostname for TLS SNI routing.
// It deliberately does not bind that hostname to the broker certificate;
// verifyBrokerServerCertificate validates the provisioned SPIFFE identity.
func validateBrokerSNIName(name string) error {
	if name == "" || len(name) > 253 || name != strings.ToLower(name) || net.ParseIP(name) != nil {
		return errors.New("broker SNI name must be a canonical DNS hostname")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return errors.New("broker SNI name must be a fully qualified DNS hostname")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("broker SNI name contains an invalid DNS label")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return errors.New("broker SNI name contains a non-DNS character")
			}
		}
	}
	return nil
}

func parseBrokerTrustRoots(bundle []byte) (*x509.CertPool, error) {
	if len(bundle) == 0 || len(bundle) > 1<<20 {
		return nil, errors.New("broker trust bundle is empty or exceeds 1 MiB")
	}
	roots := x509.NewCertPool()
	remaining := bundle
	count := 0
	for len(remaining) > 0 {
		remaining = trimPEMWhitespace(remaining)
		if len(remaining) == 0 {
			break
		}
		if !strings.HasPrefix(string(remaining), "-----BEGIN CERTIFICATE-----") {
			return nil, errors.New("broker trust bundle contains data outside certificate PEM blocks")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("broker trust bundle contains malformed or unsupported PEM")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse broker trust certificate: %w", err)
		}
		if !certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, errors.New("broker trust bundle contains a certificate that is not an authorized CA")
		}
		roots.AddCert(certificate)
		count++
		if count > 16 {
			return nil, errors.New("broker trust bundle contains more than 16 certificates")
		}
		remaining = rest
	}
	if count == 0 {
		return nil, errors.New("broker trust bundle contains no CA certificates")
	}
	return roots, nil
}

func trimPEMWhitespace(value []byte) []byte {
	for len(value) > 0 && (value[0] == ' ' || value[0] == '\n' || value[0] == '\r' || value[0] == '\t') {
		value = value[1:]
	}
	return value
}

func validateBrokerSPIFFEURI(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "spiffe" || parsed.Host != "euryphos" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		strings.ContainsAny(raw, "?#") || parsed.Opaque != "" || parsed.Path == "" || parsed.Path == "/" ||
		len(parsed.Path) > 512 || parsed.RawPath != "" {
		return errors.New("expected broker identity must be an exact spiffe://euryphos/<deployment>/<node>/nats URI")
	}
	parts := splitBrokerIdentityPath(parsed.Path)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] != "nats" {
		return errors.New("expected broker identity must identify one deployment, one node and the nats service")
	}
	for _, part := range parts {
		if !validEndpointDeviceID(part) {
			return errors.New("expected broker SPIFFE identity contains an invalid path component")
		}
	}
	return nil
}

func validateBrokerSPIFFEURIs(values []string) error {
	if len(values) == 0 {
		return errors.New("broker SPIFFE identity allowlist must contain at least one identity")
	}
	seen := make(map[string]struct{}, len(values))
	deploymentID := ""
	for _, value := range values {
		if err := validateBrokerSPIFFEURI(value); err != nil {
			return err
		}
		parsed, _ := url.Parse(value)
		parts := splitBrokerIdentityPath(parsed.Path)
		if deploymentID == "" {
			deploymentID = parts[0]
		} else if parts[0] != deploymentID {
			return errors.New("broker SPIFFE identity allowlist must contain identities from one deployment")
		}
		if _, exists := seen[value]; exists {
			return errors.New("broker SPIFFE identity allowlist contains a duplicate identity")
		}
		seen[value] = struct{}{}
	}
	return nil
}

func splitBrokerIdentityPath(path string) []string {
	if len(path) < 2 || path[0] != '/' {
		return nil
	}
	var parts []string
	start := 1
	for i := 1; i <= len(path); i++ {
		if i == len(path) || path[i] == '/' {
			parts = append(parts, path[start:i])
			start = i + 1
		}
	}
	return parts
}

func verifyBrokerServerCertificate(peerCertificates []*x509.Certificate, roots *x509.CertPool, expectedURIs []string, now time.Time) error {
	if roots == nil || len(peerCertificates) == 0 || now.IsZero() {
		return errors.New("broker certificate verification inputs are incomplete")
	}
	if err := validateBrokerSPIFFEURIs(expectedURIs); err != nil {
		return err
	}
	leaf := peerCertificates[0]
	if leaf == nil || leaf.IsCA || !leaf.BasicConstraintsValid ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(leaf.UnknownExtKeyUsage) != 0 {
		return errors.New("broker leaf must be a non-CA digital-signature certificate with ServerAuth-only EKU")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return errors.New("broker certificate must contain exactly one SPIFFE URI SAN")
	}
	identityAllowed := false
	for _, expectedURI := range expectedURIs {
		if leaf.URIs[0].String() == expectedURI {
			identityAllowed = true
			break
		}
	}
	if !identityAllowed {
		return errors.New("broker certificate SPIFFE URI is not in the provisioned identity allowlist")
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range peerCertificates[1:] {
		if certificate == nil {
			return errors.New("broker certificate chain contains a nil certificate")
		}
		intermediates.AddCert(certificate)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("broker certificate chain or validity verification failed: %w", err)
	}
	return nil
}
