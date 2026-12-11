package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	natsDeviceCRLRefreshRequestType = "device_crl_refresh_request"
	natsDeviceCRLRefreshAckType = "device_crl_refresh_ack"
	maxNATSDeviceCRLRefreshBytes = 2 << 20
)

type natsDeviceCRLRefreshRequest struct {
	ProtocolVersion int `json:"protocol_version"`
	Type string `json:"type"`
	MessageID string `json:"message_id"`
	DeviceID string `json:"device_id"`
	RequestedAt time.Time `json:"requested_at"`
}

type natsDeviceCRLRefreshMaterial struct {
	ProtocolVersion int `json:"protocol_version"`
	Status string `json:"status"`
	DeviceID string `json:"device_id"`
	IssuerCertificatePEM string `json:"issuer_certificate_pem"`
	CRLPEM string `json:"crl_pem"`
	Number string `json:"number"`
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update"`
	RevokedCount int `json:"revoked_count"`
}

type natsDeviceCRLRefreshAck struct {
	ProtocolVersion int `json:"protocol_version"`
	Type string `json:"type"`
	MessageID string `json:"message_id"`
	DeviceID string `json:"device_id"`
	Accepted bool `json:"accepted"`
	HTTPStatus int `json:"http_status"`
	Response *natsDeviceCRLRefreshMaterial `json:"response,omitempty"`
	Error string `json:"error,omitempty"`
}

func newNATSDeviceCRLRefreshMessageID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil { return "", fmt.Errorf("generate NATS CRL refresh message ID: %w", err) }
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	hexID := hex.EncodeToString(raw[:])
	return hexID[0:8]+"-"+hexID[8:12]+"-"+hexID[12:16]+"-"+hexID[16:20]+"-"+hexID[20:32], nil
}

func decodeNATSDeviceCRLRefreshAck(payload []byte, deviceID, messageID string) (natsDeviceCRLRefreshAck, error) {
	if len(payload) == 0 || len(payload) > maxNATSDeviceCRLRefreshBytes { return natsDeviceCRLRefreshAck{}, errors.New("NATS Server CRL response is empty or oversized") }
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack natsDeviceCRLRefreshAck
	if err := decoder.Decode(&ack); err != nil { return ack, errors.New("NATS Server CRL response is malformed") }
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF { return ack, errors.New("NATS Server CRL response contains trailing JSON") }
	if ack.ProtocolVersion != 1 || ack.Type != natsDeviceCRLRefreshAckType ||
		ack.DeviceID != deviceID || ack.MessageID != messageID ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return ack, errors.New("NATS Server CRL response identity or status is invalid")
	}
	if !ack.Accepted {
		if ack.Response != nil || ack.Error != "device_certificate_revocation_unavailable" { return ack, errors.New("NATS Server CRL negative response is invalid") }
		return ack, errors.New("Server certificate revocation material is unavailable")
	}
	if ack.Error != "" || ack.Response == nil { return ack, errors.New("NATS Server CRL positive response is incomplete") }
	m := ack.Response
	if m.ProtocolVersion != 1 || m.Status != "current" || m.DeviceID != deviceID ||
		m.IssuerCertificatePEM == "" || m.CRLPEM == "" || len(m.CRLPEM) > maxEndpointDeviceServerCRLBytes ||
		m.Number == "" || m.ThisUpdate.IsZero() || m.NextUpdate.IsZero() ||
		!m.NextUpdate.After(m.ThisUpdate) || m.RevokedCount < 0 {
		return ack, errors.New("NATS Server CRL material is incomplete or invalid")
	}
	return ack, nil
}

// installNATSBootstrapServerCRL validates and durably installs the signed CRL
// returned with the device certificate. It refuses issuer changes and rollback.
func installNATSBootstrapServerCRL(path string, response natsBootstrapCertificateResponse) error {
	issuer, err := parseEndpointDeviceServerCRLIssuer([]byte(response.ServerCRLIssuerCertificatePEM))
	if err != nil { return err }
	crl := []byte(response.ServerCRLPEM)
	_, metadata, err := inspectEndpointDeviceServerCRL(crl, issuer, time.Now().UTC(), false)
	if err != nil { return fmt.Errorf("verify bootstrap Server CRL: %w", err) }
	if metadata.Number.String() != response.ServerCRLNumber ||
		!metadata.ThisUpdate.Equal(response.ServerCRLThisUpdate) ||
		!metadata.NextUpdate.Equal(response.ServerCRLNextUpdate) ||
		metadata.RevokedCount != response.ServerCRLRevokedCount {
		return errors.New("bootstrap Server CRL metadata differs from signed contents")
	}
	existing, exists, err := inspectProtectedIdentityFile(path, maxEndpointDeviceServerCRLBytes)
	if err != nil { return err }
	if exists {
		_, oldMetadata, err := inspectEndpointDeviceServerCRL(existing, issuer, time.Now().UTC(), true)
		if err != nil { return fmt.Errorf("existing Server CRL is not trusted: %w", err) }
		switch metadata.Number.Cmp(oldMetadata.Number) {
		case -1: return errors.New("bootstrap Server CRL number rollback rejected")
		case 0:
			if !bytes.Equal(existing, crl) { return errors.New("bootstrap Server CRL reused a number for different contents") }
			return nil
		}
		return atomicReplaceEndpointDeviceServerCRL(path, crl)
	}
	return writeProtectedIdentityFileExclusive(path, crl, maxEndpointDeviceServerCRLBytes)
}

// refreshServerCertificateRevocationList requests signed revocation material
// over the authenticated per-device NATS request/reply subject.
func (c *Client) refreshServerCertificateRevocationList(ctx context.Context) error {
	if c == nil || ctx == nil || c.configPath == "" || c.cfg.DeviceID == "" || c.natsRuntime == nil {
		return errors.New("NATS Server CRL refresh requires an active Agent identity and NATS runtime")
	}
	c.serverCRLMu.Lock()
	defer c.serverCRLMu.Unlock()
	now := time.Now().UTC()
	crlPath, err := endpointDeviceServerCRLPath(c.configPath)
	if err != nil { return err }
	if !c.lastServerCRLRefresh.IsZero() && now.Sub(c.lastServerCRLRefresh) < endpointDeviceServerCRLRefreshInterval {
		if _, exists, inspectErr := inspectProtectedIdentityFile(crlPath, maxEndpointDeviceServerCRLBytes); inspectErr != nil { return inspectErr
		} else if exists { return nil }
	}
	messageID, err := newNATSDeviceCRLRefreshMessageID()
	if err != nil { return err }
	request := natsDeviceCRLRefreshRequest{ProtocolVersion:1, Type:natsDeviceCRLRefreshRequestType, MessageID:messageID, DeviceID:c.cfg.DeviceID, RequestedAt:now}
	payload, err := json.Marshal(request)
	if err != nil { return fmt.Errorf("encode NATS Server CRL request: %w", err) }
	if len(payload) > 4096 { return errors.New("NATS Server CRL request exceeds its size limit") }
	response, err := c.natsRuntime.Request(ctx, "euryphos.v1.devices."+c.cfg.DeviceID+".results", payload)
	if err != nil { return fmt.Errorf("request signed Server CRL over device NATS session: %w", err) }
	ack, err := decodeNATSDeviceCRLRefreshAck(response, c.cfg.DeviceID, messageID)
	if err != nil { return err }
	material := ack.Response
	issuer, err := parseEndpointDeviceServerCRLIssuer([]byte(material.IssuerCertificatePEM))
	if err != nil { return err }
	crlPEM := []byte(material.CRLPEM)
	_, metadata, err := inspectEndpointDeviceServerCRL(crlPEM, issuer, now, false)
	if err != nil { return fmt.Errorf("verify NATS Server CRL signature and freshness: %w", err) }
	if metadata.Number.String() != material.Number || !metadata.ThisUpdate.Equal(material.ThisUpdate) ||
		!metadata.NextUpdate.Equal(material.NextUpdate) || metadata.RevokedCount != material.RevokedCount {
		return errors.New("NATS Server CRL metadata differs from signed contents")
	}
	existing, exists, err := inspectProtectedIdentityFile(crlPath, maxEndpointDeviceServerCRLBytes)
	if err != nil { return err }
	changed := true
	if exists {
		_, oldMetadata, err := inspectEndpointDeviceServerCRL(existing, issuer, now, true)
		if err != nil { return fmt.Errorf("persisted Server CRL is untrusted; refusing replacement: %w", err) }
		switch metadata.Number.Cmp(oldMetadata.Number) {
		case -1: return errors.New("Server CRL number rollback rejected")
		case 0:
			if !bytes.Equal(existing, crlPEM) { return errors.New("Server reused a CRL number for different contents") }
			changed = false
		case 1:
			if err := atomicReplaceEndpointDeviceServerCRL(crlPath, crlPEM); err != nil { return err }
		}
	} else if err := writeProtectedIdentityFileExclusive(crlPath, crlPEM, maxEndpointDeviceServerCRLBytes); err != nil {
		return fmt.Errorf("persist initial signed Server CRL: %w", err)
	}
	if changed && c.agentHTTP != nil {
		if transport, ok := c.agentHTTP.Transport.(*http.Transport); ok { transport.CloseIdleConnections() }
	}
	if changed { c.natsRuntime.reconnectForCRLUpdate() }
	c.lastServerCRLRefresh = now
	return nil
}
