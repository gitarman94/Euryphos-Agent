package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"time"
)

// newDeviceMTLSHTTPClient creates the isolated transport used only for the
// dedicated Agent API listener. It never sends the enrollment/device bearer
// token. The certificate and key are re-read and revalidated at each TLS
// handshake so replacement, expiry or local tampering fails closed.
func newDeviceMTLSHTTPClient(cfg Config) (*http.Client, error) {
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

	var roots = (*tls.Config)(nil)
	if cfg.ServerCAFile != "" {
		pool, err := loadServerCAPool(cfg.ServerCAFile)
		if err != nil {
			return nil, fmt.Errorf("load Agent API server trust: %w", err)
		}
		roots = &tls.Config{RootCAs: pool}
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if roots != nil {
		tlsConfig.RootCAs = roots.RootCAs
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
		Timeout: 20 * time.Second,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}
