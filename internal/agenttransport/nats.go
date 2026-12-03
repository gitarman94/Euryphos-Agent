// Package agenttransport contains the Agent's persistent NATS/WSS transport.
// TLS verifies the trusted certificate chain and server-authentication EKU;
// the deployment uses URI service identity and deliberately does not require
// DNS-name matching.
package agenttransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

const (
	HealthProbeSubject = "euryphos.v1.health.probe"
	defaultHandshakeTimeout = 10 * time.Second
)

type Config struct {
	URL                   string
	ExpectedServerURI     string
	TrustedRootsPEM       []byte
	ClientCertificatePEM  []byte
	ClientPrivateKeyPEM   []byte
	HandshakeTimeout      time.Duration
	ReconnectDelay        func(attempt int) time.Duration
	OnDisconnect          func(error)
	OnReconnect           func()
	OnError               func(error)
}

type Transport struct {
	conn *nats.Conn
}

type tlsDialer struct {
	dialer *net.Dialer
	config *tls.Config
	handshakeTimeout time.Duration
}

func Connect(cfg Config) (*Transport, error) {
	return connect(cfg, false)
}

func connect(cfg Config, allowNon443ForIntegration bool) (*Transport, error) {
	if err := validateConfigWithPort(cfg, allowNon443ForIntegration); err != nil { return nil, err }
	if cfg.HandshakeTimeout <= 0 { cfg.HandshakeTimeout = defaultHandshakeTimeout }
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cfg.TrustedRootsPEM) {
		return nil, errors.New("NATS trusted-root bundle contains no usable certificates")
	}
	clientCertificate, err := tls.X509KeyPair(cfg.ClientCertificatePEM, cfg.ClientPrivateKeyPEM)
	if err != nil { return nil, fmt.Errorf("load NATS device client identity: %w", err) }
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs: roots,
		Certificates: []tls.Certificate{clientCertificate},
		// ServerName is set by the custom dialer to the resolved destination
		// IP. This enforces the broker's IP SAN without DNS-name matching.
		ServerName: "",
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("NATS server did not present a certificate")
			}
			for _, uri := range state.PeerCertificates[0].URIs {
				if uri.String() == cfg.ExpectedServerURI {
					return nil
				}
			}
			return fmt.Errorf("NATS server certificate does not contain expected service identity %q", cfg.ExpectedServerURI)
		},
	}
	dialer := &tlsDialer{
		dialer: &net.Dialer{Timeout: cfg.HandshakeTimeout, KeepAlive: 30 * time.Second},
		config: tlsConfig,
		handshakeTimeout: cfg.HandshakeTimeout,
	}
	reconnectDelay := cfg.ReconnectDelay
	options := []nats.Option{
		nats.Secure(tlsConfig),
		nats.SetCustomDialer(dialer),
		// Fail a first connection attempt promptly; the Agent scheduler owns
		// bounded initial retries. Once connected, nats.go reconnects forever
		// using the supplied randomized delay policy.
		nats.MaxReconnects(-1),
		nats.CustomReconnectDelay(func(attempt int) time.Duration {
			delay := reconnectDelay(attempt)
			if delay < 0 { return 0 }
			return delay
		}),
		nats.Name("Euryphos Agent"),
		nats.Timeout(cfg.HandshakeTimeout),
	}
	if cfg.OnDisconnect != nil {
		options = append(options, nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			cfg.OnDisconnect(err)
		}))
	}
	if cfg.OnReconnect != nil {
		options = append(options, nats.ReconnectHandler(func(_ *nats.Conn) {
			cfg.OnReconnect()
		}))
	}
	if cfg.OnError != nil {
		options = append(options, nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
			cfg.OnError(err)
		}))
	}
	conn, err := nats.Connect(cfg.URL, options...)
	if err != nil { return nil, fmt.Errorf("connect to Euryphos NATS/WSS endpoint: %w", err) }
	return &Transport{conn: conn}, nil
}

func validateConfig(cfg Config) error {
	return validateConfigWithPort(cfg, false)
}

func validateConfigWithPort(cfg Config, allowNon443 bool) error {
	parsed, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil { return fmt.Errorf("parse NATS endpoint URL: %w", err) }
	if parsed.Scheme != "wss" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return errors.New("NATS endpoint must be a plain wss:// URL without user info, path, query or fragment")
	}
	if port := parsed.Port(); !allowNon443 && port != "" && port != "443" {
		return errors.New("Euryphos Agent NATS/WSS transport must use TCP port 443")
	}
	expectedURI, err := url.Parse(cfg.ExpectedServerURI)
	if err != nil || expectedURI.Scheme != "spiffe" || expectedURI.Host != "euryphos" ||
		expectedURI.RawQuery != "" || expectedURI.Fragment != "" {
		return errors.New("expected NATS service identity must be a spiffe://euryphos URI")
	}
	identityParts := strings.Split(strings.Trim(expectedURI.Path, "/"), "/")
	if len(identityParts) != 3 || identityParts[0] == "" || identityParts[1] == "" || identityParts[2] != "nats" {
		return errors.New("expected NATS service identity must identify a deployment, node and nats service")
	}
	if len(cfg.TrustedRootsPEM) == 0 {
		return errors.New("NATS trusted-root bundle is required")
	}
	if len(cfg.ClientCertificatePEM) == 0 || len(cfg.ClientPrivateKeyPEM) == 0 {
		return errors.New("NATS device client certificate and private key are required")
	}
	if cfg.ReconnectDelay == nil {
		return errors.New("NATS reconnect delay policy must be supplied by the Agent scheduler")
	}
	return nil
}

func (d *tlsDialer) Dial(network, address string) (net.Conn, error) {
	if d == nil || d.dialer == nil || d.config == nil || d.handshakeTimeout <= 0 {
		return nil, errors.New("NATS TLS dialer is not configured")
	}
	if d.config.InsecureSkipVerify || d.config.ServerName != "" {
		return nil, errors.New("NATS TLS dialer must use normal chain verification and must not inherit a DNS ServerName")
	}
	if network != "tcp" {
		return nil, fmt.Errorf("NATS WSS dialer only supports TCP, got %q", network)
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil { return nil, fmt.Errorf("parse NATS broker dial address: %w", err) }
	serverIP := net.ParseIP(host)
	if serverIP == nil {
		return nil, fmt.Errorf("NATS broker dial address %q did not resolve to an IP address", address)
	}
	raw, err := d.dialer.Dial(network, address)
	if err != nil { return nil, err }
	deadline := time.Now().Add(d.handshakeTimeout)
	if err := raw.SetDeadline(deadline); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("set NATS TLS handshake deadline: %w", err)
	}
	tlsConfig := d.config.Clone()
	tlsConfig.ServerName = serverIP.String()
	secure := tls.Client(raw, tlsConfig)
	ctx, cancel := context.WithTimeout(context.Background(), d.handshakeTimeout)
	err = secure.HandshakeContext(ctx)
	cancel()
	_ = raw.SetDeadline(time.Time{})
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("verify NATS server TLS identity: %w", err)
	}
	return secure, nil
}

// SkipTLSHandshake tells nats.go the custom dialer has already completed TLS.
func (d *tlsDialer) SkipTLSHandshake() bool { return true }

func (t *Transport) Connected() bool {
	return t != nil && t.conn != nil && t.conn.IsConnected()
}

func (t *Transport) Publish(subject string, payload []byte) error {
	if t == nil || t.conn == nil { return errors.New("NATS transport is not connected") }
	return t.conn.Publish(subject, payload)
}

func (t *Transport) Subscribe(subject string, handler nats.MsgHandler) (*nats.Subscription, error) {
	if t == nil || t.conn == nil { return nil, errors.New("NATS transport is not connected") }
	return t.conn.Subscribe(subject, handler)
}

func (t *Transport) FlushTimeout(timeout time.Duration) error {
	if t == nil || t.conn == nil { return errors.New("NATS transport is not connected") }
	return t.conn.FlushTimeout(timeout)
}

func (t *Transport) Drain() error {
	if t == nil || t.conn == nil { return nil }
	return t.conn.Drain()
}

func (t *Transport) Close() {
	if t != nil && t.conn != nil { t.conn.Close() }
}
