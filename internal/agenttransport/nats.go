// Package agenttransport contains the Agent's persistent NATS/WSS transport.
// TLS verifies the trusted certificate chain and server-authentication EKU;
// the deployment uses URI service identity and deliberately does not require
// DNS-name matching.
package agenttransport

import (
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

type Config struct {
	URL                   string
	TrustedRootsPEM       []byte
	ClientCertificatePEM  []byte
	ClientPrivateKeyPEM   []byte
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
}

func Connect(cfg Config) (*Transport, error) {
	if err := validateConfig(cfg); err != nil { return nil, err }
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
		ServerName: "",
	}
	dialer := &tlsDialer{
		dialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
		config: tlsConfig,
	}
	reconnectDelay := cfg.ReconnectDelay
	options := []nats.Option{
		nats.Secure(tlsConfig),
		nats.SetCustomDialer(dialer),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1),
		nats.CustomReconnectDelay(func(attempt int) time.Duration {
			delay := reconnectDelay(attempt)
			if delay < 0 { return 0 }
			return delay
		}),
		nats.Name("Euryphos Agent"),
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
	parsed, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil { return fmt.Errorf("parse NATS endpoint URL: %w", err) }
	if parsed.Scheme != "wss" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return errors.New("NATS endpoint must be a plain wss:// URL without user info, path, query or fragment")
	}
	if port := parsed.Port(); port != "" && port != "443" {
		return errors.New("Euryphos Agent NATS/WSS transport must use TCP port 443")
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
	if d == nil || d.dialer == nil || d.config == nil {
		return nil, errors.New("NATS TLS dialer is not configured")
	}
	if d.config.InsecureSkipVerify || d.config.ServerName != "" {
		return nil, errors.New("NATS TLS dialer must use normal chain verification without DNS-name matching")
	}
	raw, err := d.dialer.Dial(network, address)
	if err != nil { return nil, err }
	secure := tls.Client(raw, d.config.Clone())
	if err := secure.Handshake(); err != nil {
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
