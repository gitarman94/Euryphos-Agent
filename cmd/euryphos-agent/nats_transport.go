package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"github.com/nats-io/nats.go"
	"net/url"
	"sync/atomic"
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
var agentNATSInboxSuffix = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_-]{1,64}$`)

// AgentNATSConfig contains only non-secret broker connection metadata. The
// shared bootstrap credential is passed separately and is never persisted by
// this transport. Broker trust is intentionally independent of browser HTTPS
// trust.
type AgentNATSConfig struct {
	URL                     string
	ServerName              string
	CAFile                  string
	DeploymentID            string
	BrokerIdentities        []string
	DeviceID                string
	DevicePrivateKeyFile    string
	DeviceCertificateFile   string
	CRLFile                 string
	UseDeviceCertificate    bool
}

type agentBrokerSettings struct {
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
	serverName := config.ServerName
	if serverName == "" {
		serverName = host
	}
	if strings.TrimSpace(serverName) != serverName || !validBrokerServerName(serverName) {
		return agentBrokerSettings{}, errors.New("Agent NATS TLS server name must be a valid DNS name or IP address")
	}
	if config.CAFile == "" || strings.TrimSpace(config.CAFile) != config.CAFile {
		return agentBrokerSettings{}, errors.New("a dedicated NATS broker CA bundle is required")
	}
	if !brokerIdentityToken.MatchString(config.DeploymentID) {
		return agentBrokerSettings{}, errors.New("Agent NATS deployment ID is required and must be a canonical identity token")
	}
	if len(config.BrokerIdentities) == 0 || len(config.BrokerIdentities) > 4096 {
		return agentBrokerSettings{}, errors.New("Agent NATS broker SPIFFE allowlist must contain between 1 and 4096 identities")
	}
	identities := make(map[string]struct{}, len(config.BrokerIdentities))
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
		if identityParts[0] != config.DeploymentID {
			return agentBrokerSettings{}, errors.New("Agent NATS broker identity belongs to a different deployment than the configured endpoint")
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
		if config.CRLFile == "" {
			return agentBrokerSettings{}, errors.New("Agent NATS device mTLS requires the protected current Server CRL file")
		}
		if _, exists, err := inspectProtectedIdentityFile(config.CRLFile, maxEndpointDeviceServerCRLBytes); err != nil || !exists {
			return agentBrokerSettings{}, errors.New("Agent NATS device mTLS requires an available protected Server CRL file")
		}
	}
	return agentBrokerSettings{
		serverName: serverName, identities: identities,
	}, nil
}

// validBrokerServerName validates the expected NATS broker server name.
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

// validateAgentBrokerIdentity validates the broker certificate against the configured identity.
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


// newAgentNATSTLSConfig builds the TLS configuration for the Agent NATS connection.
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
			now := time.Now().UTC()
			if err := verifyAgentBrokerCertificate(
				state.PeerCertificates, state.VerifiedChains,
				roots, settings.identities, settings.serverName, now,
			); err != nil {
				return err
			}
			if config.UseDeviceCertificate {
				return validateEndpointDeviceServerCRLForTLS(state, config.CRLFile, now)
			}
			return nil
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

 
// agentNATSTLSSummary contains non-secret negotiated transport diagnostics.
type agentNATSTLSSummary struct {
	TLSVersion   string
	KeyExchange  string
	CipherSuite  string
	PeerIdentity string
}

// inspectAgentNATSTLSState verifies the negotiated session, not just the TLS
// offer. The configured TLS profile limits negotiation; this assertion makes
// an unexpected runtime or broker change fail closed.
func inspectAgentNATSTLSState(state tls.ConnectionState, allowedIdentities []string) (agentNATSTLSSummary, error) {
	if !state.HandshakeComplete {
		return agentNATSTLSSummary{}, errors.New("Agent NATS TLS handshake is not complete")
	}
	if state.Version != tls.VersionTLS13 {
		return agentNATSTLSSummary{}, errors.New("Agent NATS negotiated TLS version does not satisfy the required TLS 1.3 profile")
	}
	if state.CurveID != tls.SecP384r1MLKEM1024 {
		return agentNATSTLSSummary{}, errors.New("Agent NATS negotiated key-exchange group does not satisfy the required SecP384r1MLKEM1024 profile")
	}
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return agentNATSTLSSummary{}, errors.New("Agent NATS negotiated peer certificate is unavailable")
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return agentNATSTLSSummary{}, errors.New("Agent NATS negotiated peer certificate must contain exactly one SPIFFE URI identity")
	}
	peerIdentity := leaf.URIs[0].String()
	identityAllowed := false
	for _, allowed := range allowedIdentities {
		if peerIdentity == allowed {
			identityAllowed = true
			break
		}
	}
	if !identityAllowed {
		return agentNATSTLSSummary{}, errors.New("Agent NATS negotiated peer identity is not in the provisioned broker allowlist")
	}
	cipherSuite := tls.CipherSuiteName(state.CipherSuite)
	if cipherSuite == "" || strings.HasPrefix(cipherSuite, "0x") {
		return agentNATSTLSSummary{}, errors.New("Agent NATS negotiated an unrecognized TLS cipher suite")
	}
	return agentNATSTLSSummary{
		TLSVersion:   "TLS1.3",
		KeyExchange:  "SecP384r1MLKEM1024",
		CipherSuite:  cipherSuite,
		PeerIdentity: peerIdentity,
	}, nil
}

// inspectAgentNATSTLSConnection reads the negotiated TLS state from nats.go's
// active TLS socket. This works for WSS as nats.go retains the tls.Conn.
func inspectAgentNATSTLSConnection(connection *nats.Conn, allowedIdentities []string) (agentNATSTLSSummary, error) {
	if connection == nil {
		return agentNATSTLSSummary{}, errors.New("Agent NATS connection is required for negotiated TLS verification")
	}
	state, err := connection.TLSConnectionState()
	if err != nil {
		return agentNATSTLSSummary{}, fmt.Errorf("read negotiated Agent NATS TLS state: %w", err)
	}
	return inspectAgentNATSTLSState(state, allowedIdentities)
}

func logAgentNATSTLSSummary(event string, summary agentNATSTLSSummary) {
	fmt.Fprintf(os.Stderr,
		"Euryphos Agent NATS: transport_security event=%s tls_version=%s key_exchange=%s cipher_suite=%s peer_identity=%q\n",
		event, summary.TLSVersion, summary.KeyExchange, summary.CipherSuite, summary.PeerIdentity,
	)
}

// verifyAgentBrokerCertificate validates the broker certificate presented during the TLS handshake.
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
		leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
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

// newAgentNATSInboxPrefix builds the device-scoped NATS inbox prefix.
func newAgentNATSInboxPrefix() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate isolated Agent NATS reply inbox prefix: %w", err)
	}
	return "_INBOX.EURY." + hex.EncodeToString(random[:]), nil
}

// agentNATSInboxPermission returns the exact two-token request-mux reply
// pattern that the Server auth service must include in this connection's JWT.
// NATS 1.48 subscribes at <prefix>.<request-id>.*, so both tokens are wildcarded.
// It does not grant access to another Agent's inbox or to the general _INBOX.>.
func agentNATSInboxPermission(prefix string) (string, error) {
	if !strings.HasPrefix(prefix, "_INBOX.EURY.") {
		return "", errors.New("Agent NATS reply inbox prefix is invalid")
	}
	token := strings.TrimPrefix(prefix, "_INBOX.EURY.")
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 16 || len(token) != 32 || token != strings.ToLower(token) {
		return "", errors.New("Agent NATS reply inbox prefix must contain a 128-bit random token")
	}
	return prefix + ".*.*", nil
}

type agentNATSDialer struct {
	ctx       context.Context
	connected atomic.Bool
}

// Dial opens the configured Agent NATS connection.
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
	if len(bootstrapToken) < 32 || len(bootstrapToken) > 256 {
		return errors.New("Agent NATS bootstrap credential must contain 32 to 256 non-whitespace characters")
	}
	for _, character := range bootstrapToken {
		if character < 0x21 || character > 0x7e {
			return errors.New("Agent NATS bootstrap credential must contain 32 to 256 non-whitespace ASCII characters")
		}
	}
	return nil
}

// connectAgentNATS establishes the authenticated Agent NATS connection.
func connectAgentNATS(
	ctx context.Context,
	config AgentNATSConfig,
	bootstrapToken string,
	extraOptions ...nats.Option,
) (*nats.Conn, string, error) {
	return connectAgentNATSWithReconnect(ctx, config, bootstrapToken, nil, extraOptions...)
}

func connectAgentNATSWithReconnect(
	ctx context.Context,
	config AgentNATSConfig,
	bootstrapToken string,
	onReconnect func(error),
	extraOptions ...nats.Option,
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
	options = append(options, extraOptions...)
	// Install this after caller options so no call site can accidentally
	// replace the mandatory negotiated-profile check on reconnect.
	options = append(options, nats.ReconnectHandler(func(reconnected *nats.Conn) {
		summary, inspectErr := inspectAgentNATSTLSConnection(reconnected, config.BrokerIdentities)
		if inspectErr != nil {
			if onReconnect != nil {
				onReconnect(errors.New("reconnected Agent NATS session failed negotiated TLS profile verification"))
			}
			fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: transport_security event=reconnect_rejected reason=negotiated_profile_mismatch")
			reconnected.Close()
			return
		}
		logAgentNATSTLSSummary("reconnected", summary)
		if onReconnect != nil {
			onReconnect(nil)
		}
	}))
	connection, err := nats.Connect(config.URL, options...)
	if err != nil {
		return nil, "", fmt.Errorf("connect to Euryphos NATS broker over verified hybrid WSS: %w", err)
	}
	summary, err := inspectAgentNATSTLSConnection(connection, config.BrokerIdentities)
	if err != nil {
		connection.Close()
		return nil, "", fmt.Errorf("reject Agent NATS session without the required negotiated hybrid TLS profile: %w", err)
	}
	logAgentNATSTLSSummary("connected", summary)
	return connection, prefix, nil
}

/*
requestAgentNATSBootstrap performs exactly one restricted enrollment
request/reply exchange. It deliberately exposes no general-purpose publish or
subscribe operation while the extractable shared bootstrap credential is in
use. The broker auth service must permit publish only to
agentNATSBootstrapSubject and subscribe only to the supplied session inbox.
*/
// requestAgentNATSBootstrap requests NATS bootstrap over the authenticated transport.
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
	if !agentNATSInboxSuffix.MatchString(suffix) {
		return nil, errors.New("Agent NATS enrollment reply subject is malformed")
	}
	if len(message.Data) == 0 || len(message.Data) > 2<<20 {
		return nil, errors.New("Agent NATS enrollment response is empty or oversized")
	}
	return append([]byte(nil), message.Data...), nil
}


const (
	agentNATSJobResultTimeout      = 5 * time.Second
	agentNATSConnectAttemptTimeout = 15 * time.Second
	agentNATSReconnectInitialDelay = time.Second
	agentNATSReconnectMaximumDelay = 30 * time.Second
	agentNATSShutdownTimeout = 5 * time.Second
)

var agentNATSRuntimeEnvironmentKeys = []string{
	"EURYPHOS_AGENT_NATS_URL",
	"EURYPHOS_AGENT_NATS_SERVER_NAME",
	"EURYPHOS_AGENT_NATS_CA_FILE",
	"EURYPHOS_AGENT_NATS_DEPLOYMENT_ID",
	"EURYPHOS_AGENT_NATS_BROKER_IDENTITIES",
}

// agentNATSRuntime owns one long-lived certificate-authenticated connection.
// The NATS client performs socket reconnects; this supervisor retries startup
// and recreates a connection if the client eventually closes permanently.
type agentNATSRuntime struct {
	client *Client
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu        sync.RWMutex
	connected bool
	lastError string
	conn      *nats.Conn

	closeOnce sync.Once
}

// natsRuntimeConfigured reports whether the required NATS runtime settings are present.
func natsRuntimeConfigured() bool {
	for _, key := range agentNATSRuntimeEnvironmentKeys {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return true
		}
	}
	return false
}

// startAgentNATSRuntime starts the Agent NATS connection and runtime.
func startAgentNATSRuntime(parent context.Context, client *Client) (*agentNATSRuntime, error) {
	if parent == nil {
		return nil, errors.New("Agent NATS runtime context is required")
	}
	if client == nil {
		return nil, errors.New("Agent client is required for NATS runtime")
	}
	if !natsRuntimeConfigured() {
		return nil, errors.New("routine Agent operation requires an explicit NATS broker configuration")
	}
	if _, err := agentNATSDeviceConfigFromEnvironment(client.cfg, client.configPath); err != nil {
		return nil, fmt.Errorf("validate persistent Agent NATS configuration: %w", err)
	}

	ctx, cancel := context.WithCancel(parent)
	runtime := &agentNATSRuntime{
		client: client,
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	client.natsRuntime = runtime
	go runtime.run()
	return runtime, nil
}

// run runs the Agent NATS reconnect and delivery loop.
func (r *agentNATSRuntime) run() {
	defer close(r.done)
	backoff := agentNATSReconnectInitialDelay
	for r.ctx.Err() == nil {
		config, err := agentNATSDeviceConfigFromEnvironment(r.client.cfg, r.client.configPath)
		if err == nil {
			var hasCertificate bool
			_, hasCertificate, err = inspectProtectedIdentityFile(
				r.client.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes,
			)
			if err == nil && !hasCertificate {
				err = errors.New("waiting for the Server-issued endpoint device certificate")
			}
		}
		if err != nil {
			r.setState(false, err, nil)
			if !waitAgentNATSBackoff(r.ctx, backoff) {
				return
			}
			backoff = nextAgentNATSBackoff(backoff)
			continue
		}

		connectCtx, cancel := context.WithTimeout(r.ctx, agentNATSConnectAttemptTimeout)
		statusEvents := make(chan bool, 16)
		closed := make(chan struct{})
		var closedOnce sync.Once
		emitStatus := func(connected bool) {
			select {
			case statusEvents <- connected:
			default:
			}
		}
		connection, _, connectErr := connectAgentNATSWithReconnect(
			connectCtx, config, "",
			func(reconnectErr error) {
				if reconnectErr != nil {
					r.setError(reconnectErr)
					emitStatus(false)
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: transport_security event=reconnect_rejected reason=negotiated_profile_mismatch")
					return
				}
				emitStatus(true)
				fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: device certificate session reconnected")
			},
			nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
				r.setError(err)
				emitStatus(false)
				if err != nil {
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: connection lost; reconnecting:", err)
				} else {
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: connection lost; reconnecting")
				}
			}),
			nats.ClosedHandler(func(*nats.Conn) {
				closedOnce.Do(func() { close(closed) })
			}),
		)
		cancel()
		var workSubscription *nats.Subscription
		var controlSubscription *nats.Subscription
		if connectErr == nil && r.client.journal != nil {
			if !validNATSBootstrapDeviceID(r.client.cfg.DeviceID) {
				connectErr = errors.New("Agent NATS work subscription requires a canonical device UUID")
			} else {
				workSubject := "euryphos.v1.devices." + r.client.cfg.DeviceID + ".work.available"
				workSubscription, connectErr = connection.Subscribe(workSubject, func(message *nats.Msg) {
					if err := r.client.receiveNATSWorkAvailable(connection, message); err != nil {
						fmt.Fprintln(os.Stderr, "Euryphos Agent NATS work notification:", err)
					}
				})
				if connectErr == nil {
					controlSubscription, connectErr = connection.Subscribe("euryphos.v1.devices."+r.client.cfg.DeviceID+".control", func(message *nats.Msg) {
						if err := r.client.receiveNATSJobForceCancel(connection,message); err != nil {
							fmt.Fprintln(os.Stderr,"Euryphos Agent NATS Force cancel:",err)
						}
					})
					if connectErr != nil { /* leave session setup fail-closed */ }
				}
				if connectErr == nil {
					connectErr = connection.FlushTimeout(2 * time.Second)
				}
			}
			if connectErr != nil {
				if workSubscription != nil { _ = workSubscription.Unsubscribe() }
				if controlSubscription != nil { _ = controlSubscription.Unsubscribe() }
				connection.Close()
				connectErr = fmt.Errorf("activate device-scoped NATS work subscription: %w", connectErr)
			}
		}
		if connectErr != nil {
			r.setState(false, connectErr, nil)
			if !waitAgentNATSBackoff(r.ctx, backoff) {
				return
			}
			backoff = nextAgentNATSBackoff(backoff)
			continue
		}

		backoff = agentNATSReconnectInitialDelay
		r.setState(connection.IsConnected(), nil, connection)
		fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: device certificate session connected")
		// The bootstrap exchange provisions the initial signed CRL before this
		// first TLS handshake. Refresh it only after the authenticated session
		// exists; a higher CRL closes this session so the next handshake uses it.
		refreshCtx, refreshCancel := context.WithTimeout(r.ctx, 10*time.Second)
		refreshErr := r.client.refreshServerCertificateRevocationList(refreshCtx)
		refreshCancel()
		if refreshErr != nil {
			r.setError(refreshErr)
			connection.Close()
			continue
		}
	connectionLoop:
		for {
			select {
			case <-r.ctx.Done():
				r.setState(false, nil, connection)
				fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: draining authenticated session")
				if err := drainAgentNATSConnection(connection); err != nil {
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: graceful drain:", err)
				} else {
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: authenticated session closed cleanly")
				}
				return
			case connected := <-statusEvents:
				r.setConnected(connection, connected)
			case <-closed:
				break connectionLoop
			}
		}
		r.setState(false, errors.New("NATS client connection closed; reconnecting"), connection)
		connection.Close()
		r.clearConnection(connection)
		if r.ctx.Err() != nil {
			return
		}
		if !waitAgentNATSBackoff(r.ctx, backoff) {
			return
		}
		backoff = nextAgentNATSBackoff(backoff)
	}
}

// reconnectForCRLUpdate closes the current NATS session after a newer CRL
// is durably installed. The runtime supervisor observes ClosedHandler and
// reconnects using the updated CRL at the next TLS handshake.
func (r *agentNATSRuntime) reconnectForCRLUpdate() {
	if r == nil {
		return
	}
	r.mu.RLock()
	connection := r.conn
	r.mu.RUnlock()
	if connection != nil {
		connection.Close()
	}
}

// setState updates the observable Agent NATS connection state.
func (r *agentNATSRuntime) setState(connected bool, err error, connection *nats.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if connection != nil && r.conn != nil && r.conn != connection {
		return
	}
	if connection != nil {
		r.conn = connection
	}
	r.connected = connected
	if err != nil {
		r.lastError = err.Error()
	} else if connected {
		r.lastError = ""
	}
}

// clearConnection clears the current NATS connection state.
func (r *agentNATSRuntime) clearConnection(connection *nats.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conn == connection {
		r.conn = nil
		r.connected = false
	}
}

// setConnected marks the NATS transport as connected.
func (r *agentNATSRuntime) setConnected(connection *nats.Conn, connected bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conn != connection {
		return
	}
	r.connected = connected
	if connected {
		r.lastError = ""
	}
}

// setError records the latest NATS transport error.
func (r *agentNATSRuntime) setError(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	r.lastError = err.Error()
	r.mu.Unlock()
}

// Request sends a request/reply message on the persistent device-authenticated
// session. Callers must provide an exact device-owned subject and a bounded
// context; a disconnect or lost reply is a caller-visible failure.
func (r *agentNATSRuntime) Request(ctx context.Context, subject string, payload []byte) ([]byte, error) {
	if r == nil || ctx == nil {
		return nil, errors.New("Agent NATS request runtime and context are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	connection := r.conn
	connected := r.connected
	r.mu.RUnlock()
	if !connected || connection == nil || !connection.IsConnected() {
		return nil, errors.New("Agent NATS session is not connected")
	}
	if r.client == nil || !agentNATSResultUUIDPattern.MatchString(r.client.cfg.DeviceID) ||
		subject != "euryphos.v1.devices."+r.client.cfg.DeviceID+".results" {
		return nil, errors.New("Agent NATS request subject is outside the device result permission")
	}
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return nil, errors.New("Agent NATS request payload is empty or oversized")
	}
	message := nats.NewMsg(subject)
	message.Data = append([]byte(nil), payload...)
	response, err := connection.RequestMsgWithContext(ctx, message)
	if err != nil {
		return nil, fmt.Errorf("NATS request/reply failed: %w", err)
	}
	if response == nil || len(response.Data) == 0 {
		return nil, errors.New("NATS request/reply returned an empty application response")
	}
	return append([]byte(nil), response.Data...), nil
}

// Ready reports whether the NATS runtime is ready.
func (r *agentNATSRuntime) Ready() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.connected && r.conn != nil && r.conn.IsConnected()
}

// LastError returns the latest NATS runtime error.
func (r *agentNATSRuntime) LastError() string {
	if r == nil {
		return "Agent NATS runtime is not configured"
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastError
}

// WaitReady waits until the NATS runtime becomes ready or the context ends.
func (r *agentNATSRuntime) WaitReady(ctx context.Context) error {
	if r == nil {
		return errors.New("Agent NATS runtime is not configured")
	}
	if ctx == nil {
		return errors.New("Agent NATS readiness context is required")
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if r.Ready() {
			return nil
		}
		select {
		case <-ctx.Done():
			lastError := r.LastError()
			if lastError != "" {
				return fmt.Errorf("%w (last NATS error: %s)", ctx.Err(), lastError)
			}
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Close stops the NATS runtime and releases its connection.
func (r *agentNATSRuntime) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(r.cancel)
	select {
	case <-r.done:
		return nil
	case <-time.After(agentNATSShutdownTimeout + time.Second):
		return errors.New("Agent NATS runtime did not stop before the shutdown deadline")
	}
}

// drainAgentNATSConnection drains and closes the Agent NATS connection.
func drainAgentNATSConnection(connection *nats.Conn) error {
	if connection == nil {
		return nil
	}
	// The current runtime has no business subscriptions or queued publishes.
	// If the broker is already unavailable, close the reconnecting client
	// directly rather than asking NATS to drain a socket that does not exist.
	if !connection.IsConnected() {
		connection.Close()
		return nil
	}
	finished := make(chan error, 1)
	go func() { finished <- connection.Drain() }()
	timer := time.NewTimer(agentNATSShutdownTimeout)
	defer timer.Stop()
	select {
	case err := <-finished:
		if err != nil {
			disconnected := !connection.IsConnected()
			connection.Close()
			if disconnected {
				return nil
			}
			return fmt.Errorf("drain Agent NATS connection: %w", err)
		}
		return nil
	case <-timer.C:
		connection.Close()
		return errors.New("Agent NATS graceful drain timed out; connection was closed")
	}
}

// waitAgentNATSBackoff waits for the NATS reconnect backoff interval.
func waitAgentNATSBackoff(ctx context.Context, delay time.Duration) bool {
	if ctx == nil {
		return false
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// nextAgentNATSBackoff calculates the next bounded NATS reconnect delay.
func nextAgentNATSBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return agentNATSReconnectInitialDelay
	}
	next := current * 2
	if next > agentNATSReconnectMaximumDelay {
		return agentNATSReconnectMaximumDelay
	}
	return next
}

// sleepAgentContext waits for a delay while honoring context cancellation.
func sleepAgentContext(ctx context.Context, delay time.Duration) bool {
	if ctx == nil {
		return false
	}
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

