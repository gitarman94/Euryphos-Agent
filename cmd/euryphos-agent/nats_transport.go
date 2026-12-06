package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

const (
	maxBrokerTrustBundleBytes = 1 << 20
	maxBrokerTrustCertificates = 16
	agentBrokerConnectTimeout = 10 * time.Second
	agentBrokerBootstrapUser = "euryphos-bootstrap"
	agentNATSBootstrapSubject = "euryphos.v1.bootstrap.enroll"
	maxAgentNATSBootstrapPayload = 1 << 20
)

var brokerIdentityToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// AgentNATSConfig contains only non-secret broker connection metadata. The
// shared bootstrap credential is passed separately and is never persisted by
// this transport. Broker trust is intentionally independent of browser HTTPS
// trust.
type AgentNATSConfig struct {
	URL                     string
	ServerName              string
	CAFile                  string
	BrokerIdentities        []string
	DeviceID                string
	DevicePrivateKeyFile    string
	DeviceCertificateFile   string
	UseDeviceCertificate    bool
}

type agentBrokerSettings struct {
	endpoint   string
	serverName string
	identities map[string]struct{}
}

// validateAgentNATSConfig rejects mixed transport schemes, ambiguous URLs,
// weak broker identity configuration, and incomplete per-device credentials.
func validateAgentNATSConfig(config AgentNATSConfig) (agentBrokerSettings, error) {
	raw := strings.TrimSpace(config.URL)
	if raw == "" || raw != config.URL {
		return agentBrokerSettings{}, errors.New("Agent NATS URL must be a non-empty absolute wss:// URL without surrounding whitespace")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "wss" || parsed.Host == "" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" {
		return agentBrokerSettings{}, errors.New("Agent NATS URL must be wss://host:port without credentials, path, query, or fragment")
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 {
		return agentBrokerSettings{}, errors.New("Agent NATS WSS URL must specify a valid TCP port")
	}
	host := parsed.Hostname()
	serverName := strings.TrimSpace(config.ServerName)
	if serverName == "" {
		serverName = host
	}
	if strings.TrimSpace(serverName) != serverName || !validBrokerServerName(serverName) {
		return agentBrokerSettings{}, errors.New("Agent NATS TLS server name must be a valid DNS name or IP address")
	}
	if config.CAFile == "" || strings.TrimSpace(config.CAFile) != config.CAFile {
		return agentBrokerSettings{}, errors.New("a dedicated NATS broker CA bundle is required")
	}
	if len(config.BrokerIdentities) == 0 || len(config.BrokerIdentities) > 4096 {
		return agentBrokerSettings{}, errors.New("Agent NATS broker SPIFFE allowlist must contain between 1 and 4096 identities")
	}
	identities := make(map[string]struct{}, len(config.BrokerIdentities))
	deploymentID := ""
	totalBytes := 0
	for _, identity := range config.BrokerIdentities {
		totalBytes += len(identity)
		if totalBytes > maxBrokerTrustBundleBytes {
			return agentBrokerSettings{}, errors.New("Agent NATS broker SPIFFE allowlist exceeds 1 MiB")
		}
		if err := validateAgentBrokerIdentity(identity); err != nil {
			return agentBrokerSettings{}, err
		}
		parsedIdentity, _ := url.Parse(identity)
		identityParts := strings.Split(strings.TrimPrefix(parsedIdentity.Path, "/"), "/")
		if deploymentID == "" {
			deploymentID = identityParts[0]
		} else if identityParts[0] != deploymentID {
			return agentBrokerSettings{}, errors.New("all Agent NATS broker identities must belong to the same deployment")
		}
		if _, exists := identities[identity]; exists {
			return agentBrokerSettings{}, fmt.Errorf("duplicate Agent NATS broker SPIFFE identity %q", identity)
		}
		identities[identity] = struct{}{}
	}
	if config.UseDeviceCertificate {
		if runtime.GOOS != "linux" {
			return agentBrokerSettings{}, errors.New("file-backed Agent NATS device mTLS is currently supported only on Linux")
		}
		if !validEndpointDeviceID(config.DeviceID) || config.DevicePrivateKeyFile == "" || config.DeviceCertificateFile == "" {
			return agentBrokerSettings{}, errors.New("Agent NATS device mTLS requires a valid device ID and protected key/certificate paths")
		}
	}
	return agentBrokerSettings{
		endpoint: raw, serverName: serverName, identities: identities,
	}, nil
}

func validBrokerServerName(value string) bool {
	if net.ParseIP(value) != nil {
		return true
	}
	if len(value) == 0 || len(value) > 253 || strings.ToLower(value) != value ||
		strings.HasSuffix(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func validateAgentBrokerIdentity(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "spiffe" || parsed.Host != "euryphos" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.RawPath != "" || parsed.Opaque != "" {
		return fmt.Errorf("invalid Agent NATS broker SPIFFE identity %q", raw)
	}
	parts := strings.Split(parsed.Path, "/")
	if len(parts) != 4 || parts[0] != "" || parts[3] != "nats" ||
		!brokerIdentityToken.MatchString(parts[1]) || !brokerIdentityToken.MatchString(parts[2]) {
		return fmt.Errorf("Agent NATS broker identity must be spiffe://euryphos/<deployment>/<node>/nats: %q", raw)
	}
	expected := "spiffe://euryphos/" + parts[1] + "/" + parts[2] + "/nats"
	if raw != expected {
		return fmt.Errorf("Agent NATS broker SPIFFE identity is not canonical: %q", raw)
	}
	return nil
}

// loadDedicatedBrokerCAPool trusts only the explicitly provisioned broker CA
// bundle. It deliberately does not append operating-system public roots.
func loadDedicatedBrokerCAPool(path string) (*x509.CertPool, error) {
	if path == "" || strings.TrimSpace(path) != path {
		return nil, errors.New("dedicated NATS broker CA path is invalid")
	}
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect dedicated NATS broker CA bundle: %w", err)
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 || !linkInfo.Mode().IsRegular() ||
		linkInfo.Size() <= 0 || linkInfo.Size() > maxBrokerTrustBundleBytes {
		return nil, errors.New("dedicated NATS broker CA bundle must be a bounded regular non-symlink file")
	}
	if linkInfo.Mode().Perm()&0022 != 0 {
		return nil, errors.New("dedicated NATS broker CA bundle must not be group-writable or world-writable")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open dedicated NATS broker CA bundle: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect opened NATS broker CA bundle: %w", err)
	}
	if !os.SameFile(linkInfo, openedInfo) {
		return nil, errors.New("dedicated NATS broker CA bundle changed while being opened")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBrokerTrustBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read dedicated NATS broker CA bundle: %w", err)
	}
	if len(data) == 0 || len(data) > maxBrokerTrustBundleBytes {
		return nil, errors.New("dedicated NATS broker CA bundle is empty or oversized")
	}
	roots := x509.NewCertPool()
	remaining := data
	count := 0
	for {
		remaining = bytes.TrimSpace(remaining)
		if len(remaining) == 0 {
			break
		}
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN ")) {
			return nil, errors.New("dedicated NATS broker CA bundle contains non-PEM data")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("dedicated NATS broker CA bundle contains malformed or non-certificate PEM data")
		}
		certificates, err := x509.ParseCertificates(block.Bytes)
		if err != nil || len(certificates) != 1 {
			return nil, errors.New("dedicated NATS broker CA bundle contains an invalid certificate")
		}
		cert := certificates[0]
		if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("dedicated NATS broker trust certificate %q is not a CA signing certificate", cert.Subject.String())
		}
		roots.AddCert(cert)
		count++
		if count > maxBrokerTrustCertificates {
			return nil, errors.New("dedicated NATS broker CA bundle contains too many certificates")
		}
		remaining = rest
	}
	if count == 0 {
		return nil, errors.New("dedicated NATS broker CA bundle contains no CA certificates")
	}
	return roots, nil
}


func newAgentNATSTLSConfig(config AgentNATSConfig) (*tls.Config, error) {
	settings, err := validateAgentNATSConfig(config)
	if err != nil {
		return nil, err
	}
	roots, err := loadDedicatedBrokerCAPool(config.CAFile)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		RootCAs: roots,
		ServerName: settings.serverName,
		InsecureSkipVerify: false,
		VerifyConnection: func(state tls.ConnectionState) error {
			return verifyAgentBrokerCertificate(
				state.PeerCertificates, state.VerifiedChains,
				roots, settings.identities, settings.serverName, time.Now().UTC(),
			)
		},
	}
	if config.UseDeviceCertificate {
		tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			privateKeyPEM, hasKey, err := inspectProtectedIdentityFile(config.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
			if err != nil || !hasKey {
				return nil, errors.New("protected endpoint private key is unavailable or invalid for Agent NATS authentication")
			}
			chainPEM, hasChain, err := inspectProtectedIdentityFile(config.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
			if err != nil || !hasChain {
				return nil, errors.New("protected endpoint client certificate is unavailable or invalid for Agent NATS authentication")
			}
			if err := validateEndpointDeviceCertificate(config.DeviceID, privateKeyPEM, chainPEM, time.Now().UTC()); err != nil {
				return nil, fmt.Errorf("validate endpoint certificate before Agent NATS authentication: %w", err)
			}
			pair, err := tls.X509KeyPair(chainPEM, privateKeyPEM)
			if err != nil {
				return nil, errors.New("protected endpoint certificate and private key do not form a valid Agent NATS identity")
			}
			return &pair, nil
		}
	}
	return tlsConfig, nil
}

func verifyAgentBrokerCertificate(
	peerCertificates []*x509.Certificate,
	verifiedChains [][]*x509.Certificate,
	roots *x509.CertPool,
	allowed map[string]struct{},
	serverName string,
	now time.Time,
) error {
	if len(peerCertificates) == 0 || len(verifiedChains) == 0 || len(verifiedChains[0]) < 2 ||
		roots == nil || len(allowed) == 0 || serverName == "" || now.IsZero() {
		return errors.New("Agent NATS broker verification inputs or standard verified chain are incomplete")
	}
	leaf := peerCertificates[0]
	if leaf == nil || leaf.IsCA || !leaf.BasicConstraintsValid ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		leaf.KeyUsage&x509.KeyUsageCertSign != 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(leaf.UnknownExtKeyUsage) != 0 {
		return errors.New("Agent NATS broker leaf must be a digital-signature ServerAuth end-entity certificate")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return errors.New("Agent NATS broker certificate must contain exactly one SPIFFE URI SAN")
	}
	if _, allowedIdentity := allowed[leaf.URIs[0].String()]; !allowedIdentity {
		return errors.New("Agent NATS broker SPIFFE URI is not in the deployment allowlist")
	}
	if !bytes.Equal(leaf.Raw, verifiedChains[0][0].Raw) {
		return errors.New("Agent NATS broker peer leaf differs from its standard verified chain")
	}
	intermediates := x509.NewCertPool()
	for _, intermediate := range peerCertificates[1:] {
		if intermediate == nil || !intermediate.IsCA || !intermediate.BasicConstraintsValid ||
			intermediate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return errors.New("Agent NATS broker chain contains a non-signing intermediate")
		}
		intermediates.AddCert(intermediate)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		DNSName: serverName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("Agent NATS broker PKIX, DNS SAN, validity or ServerAuth verification failed: %w", err)
	}
	return nil
}

func newAgentNATSInboxPrefix() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate isolated Agent NATS reply inbox prefix: %w", err)
	}
	return "_INBOX.EURY." + hex.EncodeToString(random[:]), nil
}

// agentNATSInboxPermission returns the exact one-token reply-inbox subscription
// pattern that the Server auth service must include in this connection's JWT.
// It does not grant access to another Agent's inbox or to the general _INBOX.>.
func agentNATSInboxPermission(prefix string) (string, error) {
	if !strings.HasPrefix(prefix, "_INBOX.EURY.") || strings.ContainsAny(prefix, "*> 	
") {
		return "", errors.New("Agent NATS reply inbox prefix is invalid")
	}
	token := strings.TrimPrefix(prefix, "_INBOX.EURY.")
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 16 || len(token) != 32 {
		return "", errors.New("Agent NATS reply inbox prefix must contain a 128-bit random token")
	}
	return prefix + ".*", nil
}

type agentNATSDialer struct {
	ctx       context.Context
	connected atomic.Bool
}

func (d *agentNATSDialer) Dial(network, address string) (net.Conn, error) {
	if d.ctx == nil {
		return nil, errors.New("Agent NATS dial context is required")
	}
	dialContext := context.Background()
	if !d.connected.Load() {
		dialContext = d.ctx
	}
	dialer := net.Dialer{Timeout: agentBrokerConnectTimeout}
	connection, err := dialer.DialContext(dialContext, network, address)
	if err == nil {
		// Only the first successful socket uses the caller's short-lived
		// startup context. Later NATS reconnects must survive that context.
		d.connected.Store(true)
	}
	return connection, err
}

// connectAgentNATS opens the WSS session using either the restricted one-shot
// bootstrap credential or the endpoint's already-issued device certificate.
// The per-session inbox prefix is published as the NATS client name so the
// Server auth callout can grant only that exact reply capability.
func validateAgentNATSBootstrapCredential(bootstrapToken string) error {
	if len(bootstrapToken) < 32 || len(bootstrapToken) > 256 ||
		strings.TrimSpace(bootstrapToken) != bootstrapToken ||
		strings.ContainsAny(bootstrapToken, " \\t\\r\\n") {
		return errors.New("Agent NATS bootstrap credential must contain 32 to 256 non-whitespace characters")
	}
	return nil
}

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

const (
	maxBrokerTrustBundleBytes = 1 << 20
	maxBrokerTrustCertificates = 16
	agentBrokerConnectTimeout = 10 * time.Second
	agentBrokerBootstrapUser = "euryphos-bootstrap"
	agentNATSBootstrapSubject = "euryphos.v1.bootstrap.enroll"
	maxAgentNATSBootstrapPayload = 1 << 20
)

var brokerIdentityToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// AgentNATSConfig contains only non-secret broker connection metadata. The
// shared bootstrap credential is passed separately and is never persisted by
// this transport. Broker trust is intentionally independent of browser HTTPS
// trust.
type AgentNATSConfig struct {
	URL                     string
	ServerName              string
	CAFile                  string
	BrokerIdentities        []string
	DeviceID                string
	DevicePrivateKeyFile    string
	DeviceCertificateFile   string
	UseDeviceCertificate    bool
}

type agentBrokerSettings struct {
	endpoint   string
	serverName string
	identities map[string]struct{}
}

// validateAgentNATSConfig rejects mixed transport schemes, ambiguous URLs,
// weak broker identity configuration, and incomplete per-device credentials.
func validateAgentNATSConfig(config AgentNATSConfig) (agentBrokerSettings, error) {
	raw := strings.TrimSpace(config.URL)
	if raw == "" || raw != config.URL {
		return agentBrokerSettings{}, errors.New("Agent NATS URL must be a non-empty absolute wss:// URL without surrounding whitespace")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "wss" || parsed.Host == "" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" {
		return agentBrokerSettings{}, errors.New("Agent NATS URL must be wss://host:port without credentials, path, query, or fragment")
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 {
		return agentBrokerSettings{}, errors.New("Agent NATS WSS URL must specify a valid TCP port")
	}
	host := parsed.Hostname()
	serverName := strings.TrimSpace(config.ServerName)
	if serverName == "" {
		serverName = host
	}
	if strings.TrimSpace(serverName) != serverName || !validBrokerServerName(serverName) {
		return agentBrokerSettings{}, errors.New("Agent NATS TLS server name must be a valid DNS name or IP address")
	}
	if config.CAFile == "" || strings.TrimSpace(config.CAFile) != config.CAFile {
		return agentBrokerSettings{}, errors.New("a dedicated NATS broker CA bundle is required")
	}
	if len(config.BrokerIdentities) == 0 || len(config.BrokerIdentities) > 4096 {
		return agentBrokerSettings{}, errors.New("Agent NATS broker SPIFFE allowlist must contain between 1 and 4096 identities")
	}
	identities := make(map[string]struct{}, len(config.BrokerIdentities))
	deploymentID := ""
	totalBytes := 0
	for _, identity := range config.BrokerIdentities {
		totalBytes += len(identity)
		if totalBytes > maxBrokerTrustBundleBytes {
			return agentBrokerSettings{}, errors.New("Agent NATS broker SPIFFE allowlist exceeds 1 MiB")
		}
		if err := validateAgentBrokerIdentity(identity); err != nil {
			return agentBrokerSettings{}, err
		}
		parsedIdentity, _ := url.Parse(identity)
		identityParts := strings.Split(strings.TrimPrefix(parsedIdentity.Path, "/"), "/")
		if deploymentID == "" {
			deploymentID = identityParts[0]
		} else if identityParts[0] != deploymentID {
			return agentBrokerSettings{}, errors.New("all Agent NATS broker identities must belong to the same deployment")
		}
		if _, exists := identities[identity]; exists {
			return agentBrokerSettings{}, fmt.Errorf("duplicate Agent NATS broker SPIFFE identity %q", identity)
		}
		identities[identity] = struct{}{}
	}
	if config.UseDeviceCertificate {
		if runtime.GOOS != "linux" {
			return agentBrokerSettings{}, errors.New("file-backed Agent NATS device mTLS is currently supported only on Linux")
		}
		if !validEndpointDeviceID(config.DeviceID) || config.DevicePrivateKeyFile == "" || config.DeviceCertificateFile == "" {
			return agentBrokerSettings{}, errors.New("Agent NATS device mTLS requires a valid device ID and protected key/certificate paths")
		}
	}
	return agentBrokerSettings{
		endpoint: raw, serverName: serverName, identities: identities,
	}, nil
}

func validBrokerServerName(value string) bool {
	if net.ParseIP(value) != nil {
		return true
	}
	if len(value) == 0 || len(value) > 253 || strings.ToLower(value) != value ||
		strings.HasSuffix(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func validateAgentBrokerIdentity(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "spiffe" || parsed.Host != "euryphos" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.RawPath != "" || parsed.Opaque != "" {
		return fmt.Errorf("invalid Agent NATS broker SPIFFE identity %q", raw)
	}
	parts := strings.Split(parsed.Path, "/")
	if len(parts) != 4 || parts[0] != "" || parts[3] != "nats" ||
		!brokerIdentityToken.MatchString(parts[1]) || !brokerIdentityToken.MatchString(parts[2]) {
		return fmt.Errorf("Agent NATS broker identity must be spiffe://euryphos/<deployment>/<node>/nats: %q", raw)
	}
	expected := "spiffe://euryphos/" + parts[1] + "/" + parts[2] + "/nats"
	if raw != expected {
		return fmt.Errorf("Agent NATS broker SPIFFE identity is not canonical: %q", raw)
	}
	return nil
}

// loadDedicatedBrokerCAPool trusts only the explicitly provisioned broker CA
// bundle. It deliberately does not append operating-system public roots.
func loadDedicatedBrokerCAPool(path string) (*x509.CertPool, error) {
	if path == "" || strings.TrimSpace(path) != path {
		return nil, errors.New("dedicated NATS broker CA path is invalid")
	}
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect dedicated NATS broker CA bundle: %w", err)
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 || !linkInfo.Mode().IsRegular() ||
		linkInfo.Size() <= 0 || linkInfo.Size() > maxBrokerTrustBundleBytes {
		return nil, errors.New("dedicated NATS broker CA bundle must be a bounded regular non-symlink file")
	}
	if linkInfo.Mode().Perm()&0022 != 0 {
		return nil, errors.New("dedicated NATS broker CA bundle must not be group-writable or world-writable")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open dedicated NATS broker CA bundle: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect opened NATS broker CA bundle: %w", err)
	}
	if !os.SameFile(linkInfo, openedInfo) {
		return nil, errors.New("dedicated NATS broker CA bundle changed while being opened")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBrokerTrustBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read dedicated NATS broker CA bundle: %w", err)
	}
	if len(data) == 0 || len(data) > maxBrokerTrustBundleBytes {
		return nil, errors.New("dedicated NATS broker CA bundle is empty or oversized")
	}
	roots := x509.NewCertPool()
	remaining := data
	count := 0
	for {
		remaining = bytes.TrimSpace(remaining)
		if len(remaining) == 0 {
			break
		}
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN ")) {
			return nil, errors.New("dedicated NATS broker CA bundle contains non-PEM data")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("dedicated NATS broker CA bundle contains malformed or non-certificate PEM data")
		}
		certificates, err := x509.ParseCertificates(block.Bytes)
		if err != nil || len(certificates) != 1 {
			return nil, errors.New("dedicated NATS broker CA bundle contains an invalid certificate")
		}
		cert := certificates[0]
		if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("dedicated NATS broker trust certificate %q is not a CA signing certificate", cert.Subject.String())
		}
		roots.AddCert(cert)
		count++
		if count > maxBrokerTrustCertificates {
			return nil, errors.New("dedicated NATS broker CA bundle contains too many certificates")
		}
		remaining = rest
	}
	if count == 0 {
		return nil, errors.New("dedicated NATS broker CA bundle contains no CA certificates")
	}
	return roots, nil
}


func newAgentNATSTLSConfig(config AgentNATSConfig) (*tls.Config, error) {
	settings, err := validateAgentNATSConfig(config)
	if err != nil {
		return nil, err
	}
	roots, err := loadDedicatedBrokerCAPool(config.CAFile)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		RootCAs: roots,
		ServerName: settings.serverName,
		InsecureSkipVerify: false,
		VerifyConnection: func(state tls.ConnectionState) error {
			return verifyAgentBrokerCertificate(
				state.PeerCertificates, state.VerifiedChains,
				roots, settings.identities, settings.serverName, time.Now().UTC(),
			)
		},
	}
	if config.UseDeviceCertificate {
		tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			privateKeyPEM, hasKey, err := inspectProtectedIdentityFile(config.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
			if err != nil || !hasKey {
				return nil, errors.New("protected endpoint private key is unavailable or invalid for Agent NATS authentication")
			}
			chainPEM, hasChain, err := inspectProtectedIdentityFile(config.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
			if err != nil || !hasChain {
				return nil, errors.New("protected endpoint client certificate is unavailable or invalid for Agent NATS authentication")
			}
			if err := validateEndpointDeviceCertificate(config.DeviceID, privateKeyPEM, chainPEM, time.Now().UTC()); err != nil {
				return nil, fmt.Errorf("validate endpoint certificate before Agent NATS authentication: %w", err)
			}
			pair, err := tls.X509KeyPair(chainPEM, privateKeyPEM)
			if err != nil {
				return nil, errors.New("protected endpoint certificate and private key do not form a valid Agent NATS identity")
			}
			return &pair, nil
		}
	}
	return tlsConfig, nil
}

func verifyAgentBrokerCertificate(
	peerCertificates []*x509.Certificate,
	verifiedChains [][]*x509.Certificate,
	roots *x509.CertPool,
	allowed map[string]struct{},
	serverName string,
	now time.Time,
) error {
	if len(peerCertificates) == 0 || len(verifiedChains) == 0 || len(verifiedChains[0]) < 2 ||
		roots == nil || len(allowed) == 0 || serverName == "" || now.IsZero() {
		return errors.New("Agent NATS broker verification inputs or standard verified chain are incomplete")
	}
	leaf := peerCertificates[0]
	if leaf == nil || leaf.IsCA || !leaf.BasicConstraintsValid ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		leaf.KeyUsage&x509.KeyUsageCertSign != 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(leaf.UnknownExtKeyUsage) != 0 {
		return errors.New("Agent NATS broker leaf must be a digital-signature ServerAuth end-entity certificate")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return errors.New("Agent NATS broker certificate must contain exactly one SPIFFE URI SAN")
	}
	if _, allowedIdentity := allowed[leaf.URIs[0].String()]; !allowedIdentity {
		return errors.New("Agent NATS broker SPIFFE URI is not in the deployment allowlist")
	}
	if !bytes.Equal(leaf.Raw, verifiedChains[0][0].Raw) {
		return errors.New("Agent NATS broker peer leaf differs from its standard verified chain")
	}
	intermediates := x509.NewCertPool()
	for _, intermediate := range peerCertificates[1:] {
		if intermediate == nil || !intermediate.IsCA || !intermediate.BasicConstraintsValid ||
			intermediate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return errors.New("Agent NATS broker chain contains a non-signing intermediate")
		}
		intermediates.AddCert(intermediate)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		DNSName: serverName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("Agent NATS broker PKIX, DNS SAN, validity or ServerAuth verification failed: %w", err)
	}
	return nil
}

func newAgentNATSInboxPrefix() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate isolated Agent NATS reply inbox prefix: %w", err)
	}
	return "_INBOX.EURY." + hex.EncodeToString(random[:]), nil
}

// agentNATSInboxPermission returns the exact one-token reply-inbox subscription
// pattern that the Server auth service must include in this connection's JWT.
// It does not grant access to another Agent's inbox or to the general _INBOX.>.
func agentNATSInboxPermission(prefix string) (string, error) {
	if !strings.HasPrefix(prefix, "_INBOX.EURY.") || strings.ContainsAny(prefix, "*> 	
") {
		return "", errors.New("Agent NATS reply inbox prefix is invalid")
	}
	token := strings.TrimPrefix(prefix, "_INBOX.EURY.")
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 16 || len(token) != 32 {
		return "", errors.New("Agent NATS reply inbox prefix must contain a 128-bit random token")
	}
	return prefix + ".*", nil
}

type agentNATSDialer struct {
	ctx       context.Context
	connected atomic.Bool
}

func (d *agentNATSDialer) Dial(network, address string) (net.Conn, error) {
	if d.ctx == nil {
		return nil, errors.New("Agent NATS dial context is required")
	}
	dialContext := context.Background()
	if !d.connected.Load() {
		dialContext = d.ctx
	}
	dialer := net.Dialer{Timeout: agentBrokerConnectTimeout}
	connection, err := dialer.DialContext(dialContext, network, address)
	if err == nil {
		// Only the first successful socket uses the caller's short-lived
		// startup context. Later NATS reconnects must survive that context.
		d.connected.Store(true)
	}
	return connection, err
}

// connectAgentNATS opens the WSS session using either the restricted one-shot
// bootstrap credential or the endpoint's already-issued device certificate.
// The per-session inbox prefix is published as the NATS client name so the
// Server auth callout can grant only that exact reply capability.
func connectAgentNATS(
	ctx context.Context,
	config AgentNATSConfig,
	bootstrapToken string,
) (*nats.Conn, string, error) {
	if ctx == nil {
		return nil, "", errors.New("Agent NATS connection context is required")
	}
	if config.UseDeviceCertificate == (bootstrapToken != "") {
		return nil, "", errors.New("choose exactly one Agent NATS authentication mode: shared bootstrap or device certificate")
	}
	if !config.UseDeviceCertificate {
		if err := validateAgentNATSBootstrapCredential(bootstrapToken); err != nil {
			return nil, "", err
		}
	}
	tlsConfig, err := newAgentNATSTLSConfig(config)
	if err != nil {
		return nil, "", err
	}
	prefix, err := newAgentNATSInboxPrefix()
	if err != nil {
		return nil, "", err
	}
	timeout := agentBrokerConnectTimeout
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, "", context.DeadlineExceeded
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	options := []nats.Option{
		nats.Secure(tlsConfig),
		nats.Timeout(timeout),
		nats.SetCustomDialer(&agentNATSDialer{ctx: ctx}),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second),
		nats.ReconnectJitter(250*time.Millisecond, 250*time.Millisecond),
		nats.Name(prefix),
		nats.CustomInboxPrefix(prefix),
	}
	if !config.UseDeviceCertificate {
		options = append(options, nats.UserInfo(agentBrokerBootstrapUser, bootstrapToken))
	}
	connection, err := nats.Connect(config.URL, options...)
	if err != nil {
		return nil, "", fmt.Errorf("connect to Euryphos NATS broker over verified hybrid WSS: %w", err)
	}
	return connection, prefix, nil
}

/*
requestAgentNATSBootstrap performs exactly one restricted enrollment
request/reply exchange. It deliberately exposes no general-purpose publish or
subscribe operation while the extractable shared bootstrap credential is in
use. The broker auth service must permit publish only to
agentNATSBootstrapSubject and subscribe only to the supplied session inbox.
*/
func requestAgentNATSBootstrap(
	ctx context.Context,
	config AgentNATSConfig,
	bootstrapToken string,
	payload []byte,
) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("Agent NATS bootstrap context is required")
	}
	if err := validateAgentNATSBootstrapCredential(bootstrapToken); err != nil {
		return nil, err
	}
	if len(payload) == 0 || len(payload) > maxAgentNATSBootstrapPayload {
		return nil, errors.New("Agent NATS bootstrap request is empty or oversized")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	connection, inboxPrefix, err := connectAgentNATS(ctx, config, bootstrapToken)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	timeout := agentBrokerConnectTimeout
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, context.DeadlineExceeded
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	message, err := connection.Request(agentNATSBootstrapSubject, payload, timeout)
	if err != nil {
		return nil, fmt.Errorf("restricted Agent NATS enrollment request failed: %w", err)
	}
	if message == nil || !strings.HasPrefix(message.Subject, inboxPrefix+".") {
		return nil, errors.New("Agent NATS enrollment reply did not arrive on this session's response inbox")
	}
	suffix := strings.TrimPrefix(message.Subject, inboxPrefix+".")
	if suffix == "" || strings.ContainsAny(suffix, ".*> \t\r\n") {
		return nil, errors.New("Agent NATS enrollment reply subject is malformed")
	}
	if len(message.Data) == 0 || len(message.Data) > maxAgentNATSBootstrapPayload {
		return nil, errors.New("Agent NATS enrollment response is empty or oversized")
	}
	return append([]byte(nil), message.Data...), nil
}
