package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime"
	"time"
)


// validateAgentMTLSURLs keeps the bootstrap certificate-issuance route on
// HTTPS as well as requiring HTTPS for the dedicated mTLS listener. A local
// insecure-HTTP test exception must never weaken device identity bootstrap.
func validateAgentMTLSURLs(serverURL, agentAPIURL string) error {
	if agentAPIURL == "" {
		return nil
	}
	server, err := url.Parse(serverURL)
	if err != nil || server.Scheme != "https" {
		return errors.New("dedicated device mTLS requires an HTTPS enrollment and certificate-issuance origin")
	}
	if err := validateServerURL(agentAPIURL, false); err != nil {
		return fmt.Errorf("dedicated Agent API URL: %w", err)
	}
	return nil
}

// newDeviceMTLSHTTPClient creates the isolated transport used only for the
// dedicated Agent API listener. It never sends the enrollment/device bearer
// token. The certificate and key are re-read and revalidated at each TLS
// handshake so replacement, expiry or local tampering fails closed.
func newDeviceMTLSHTTPClient(cfg Config) (*http.Client, error) {
	return newDeviceMTLSHTTPClientWithCRL(cfg, "")
}

// newDeviceMTLSHTTPClientWithCRL retains normal TLS chain verification and
// additionally checks the verified Server leaf against the protected CRL.
func newDeviceMTLSHTTPClientWithCRL(cfg Config, crlPath string) (*http.Client, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("file-backed device mTLS identity is supported only on Linux")
	}
	if cfg.AgentAPIURL == "" {
		return nil, errors.New("dedicated Agent API URL is required for device mTLS")
	}
	if err := validateServerURL(cfg.AgentAPIURL, false); err != nil {
		return nil, fmt.Errorf("dedicated Agent API URL: %w", err)
	}
	if !validEndpointDeviceID(cfg.DeviceID) || cfg.DevicePrivateKeyFile == "" || cfg.DeviceCertificateFile == "" {
		return nil, errors.New("valid device ID and protected endpoint key/certificate paths are required")
	}

	var rootPool *x509.CertPool
	if cfg.ServerCAFile != "" {
		pool, err := loadServerCAPool(cfg.ServerCAFile)
		if err != nil {
			return nil, fmt.Errorf("load Agent API server trust: %w", err)
		}
		rootPool = pool
	}
	tlsConfig := &tls.Config{
		// This listener is provisioned with the controlled Agent mTLS
		// profile. Do not permit classical-only or pre-TLS-1.3 fallback.
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		RootCAs:          rootPool,
	}
	if crlPath != "" {
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			return validateEndpointDeviceServerCRLForTLS(state, crlPath, time.Now().UTC())
		}
	}
	tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		privateKeyPEM, hasKey, err := inspectProtectedIdentityFile(cfg.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
		if err != nil || !hasKey {
			return nil, errors.New("protected endpoint private key is unavailable or invalid")
		}
		chainPEM, hasChain, err := inspectProtectedIdentityFile(cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
		if err != nil || !hasChain {
			return nil, errors.New("protected endpoint client certificate is unavailable or invalid")
		}
		if err := validateEndpointDeviceCertificate(cfg.DeviceID, privateKeyPEM, chainPEM, time.Now().UTC()); err != nil {
			return nil, fmt.Errorf("validate endpoint client certificate before TLS authentication: %w", err)
		}
		certificate, err := tls.X509KeyPair(chainPEM, privateKeyPEM)
		if err != nil {
			return nil, errors.New("protected endpoint certificate and private key do not form a valid TLS identity")
		}
		return &certificate, nil
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return &http.Client{
		Timeout:       20 * time.Second,
		Transport:     transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}
