package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	agentNATSDeviceCertificateRenewalStageRequestType = "device_certificate_renewal_stage_request"
	agentNATSDeviceCertificateRenewalStageAckType     = "device_certificate_renewal_stage_ack"
	agentNATSDeviceCertificateRenewalStageTimeout     = 10 * time.Second
)

type agentNATSDeviceCertificateRenewalStageRequest struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	DeviceID        string    `json:"device_id"`
	CSRPEM          string    `json:"csr_pem"`
	RequestedAt     time.Time `json:"requested_at"`
}

type agentNATSDeviceCertificateRenewalStageAck struct {
	ProtocolVersion int                                  `json:"protocol_version"`
	Type            string                               `json:"type"`
	MessageID       string                               `json:"message_id"`
	DeviceID        string                               `json:"device_id"`
	Accepted        bool                                 `json:"accepted"`
	HTTPStatus      int                                  `json:"http_status"`
	Response        *endpointDeviceCertificateRenewalResponse `json:"response,omitempty"`
	Error           string                               `json:"error,omitempty"`
}

type agentNATSDeviceCertificateRenewalStageError struct {
	StatusCode int
	Code       string
}

func (e *agentNATSDeviceCertificateRenewalStageError) Error() string {
	if e == nil {
		return "NATS device-certificate renewal stage was rejected"
	}
	return fmt.Sprintf("Server rejected NATS device-certificate renewal stage with status %d: %s", e.StatusCode, e.Code)
}

func validateAgentNATSDeviceCertificateRenewalStageRequest(request agentNATSDeviceCertificateRenewalStageRequest) error {
	if request.ProtocolVersion != agentNATSWorkMessageVersion ||
		request.Type != agentNATSDeviceCertificateRenewalStageRequestType ||
		!agentNATSResultUUIDPattern.MatchString(request.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(request.DeviceID) ||
		len(request.CSRPEM) == 0 || len(request.CSRPEM) > maxDeviceCSRBytes ||
		request.RequestedAt.IsZero() {
		return errors.New("NATS device-certificate renewal request has an unsupported version or invalid identity")
	}
	return nil
}

func encodeAgentNATSDeviceCertificateRenewalStageRequest(request agentNATSDeviceCertificateRenewalStageRequest) ([]byte, error) {
	if err := validateAgentNATSDeviceCertificateRenewalStageRequest(request); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("encode NATS device-certificate renewal request: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return nil, errors.New("NATS device-certificate renewal request is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSDeviceCertificateRenewalStageRequest(payload []byte) (agentNATSDeviceCertificateRenewalStageRequest, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return agentNATSDeviceCertificateRenewalStageRequest{}, errors.New("NATS device-certificate renewal request is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request agentNATSDeviceCertificateRenewalStageRequest
	if err := decoder.Decode(&request); err != nil {
		return agentNATSDeviceCertificateRenewalStageRequest{}, errors.New("NATS device-certificate renewal request is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSDeviceCertificateRenewalStageRequest{}, errors.New("NATS device-certificate renewal request contains trailing JSON")
	}
	if err := validateAgentNATSDeviceCertificateRenewalStageRequest(request); err != nil {
		return agentNATSDeviceCertificateRenewalStageRequest{}, err
	}
	return request, nil
}

func validateAgentNATSDeviceCertificateRenewalStageAck(ack agentNATSDeviceCertificateRenewalStageAck) error {
	if ack.ProtocolVersion != agentNATSWorkMessageVersion ||
		ack.Type != agentNATSDeviceCertificateRenewalStageAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return errors.New("NATS device-certificate renewal acknowledgement has invalid identity or status")
	}
	if ack.Accepted {
		response := ack.Response
		if ack.Error != "" || response == nil || response.Status != "staged" ||
			response.DeviceID != ack.DeviceID || !validEndpointCertificateRotationID(response.RotationID) ||
			response.CertificateChainPEM == "" || len(response.CertificateChainPEM) > maxEndpointDeviceCertificateBytes ||
			response.FingerprintSHA256 == "" || response.PreviousFingerprintSHA256 == "" ||
			response.SerialNumber == "" || response.IssuedAt == "" || response.ExpiresAt == "" {
			return errors.New("positive NATS device-certificate renewal acknowledgement is incomplete")
		}
	} else if ack.Response != nil || ack.Error == "" || len(ack.Error) > 128 {
		return errors.New("negative NATS device-certificate renewal acknowledgement has invalid fields")
	}
	return nil
}

func encodeAgentNATSDeviceCertificateRenewalStageAck(ack agentNATSDeviceCertificateRenewalStageAck) ([]byte, error) {
	if err := validateAgentNATSDeviceCertificateRenewalStageAck(ack); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(ack)
	if err != nil {
		return nil, fmt.Errorf("encode NATS device-certificate renewal acknowledgement: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return nil, errors.New("NATS device-certificate renewal acknowledgement is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSDeviceCertificateRenewalStageAck(payload []byte) (agentNATSDeviceCertificateRenewalStageAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return agentNATSDeviceCertificateRenewalStageAck{}, errors.New("NATS device-certificate renewal acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSDeviceCertificateRenewalStageAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSDeviceCertificateRenewalStageAck{}, errors.New("NATS device-certificate renewal acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSDeviceCertificateRenewalStageAck{}, errors.New("NATS device-certificate renewal acknowledgement contains trailing JSON")
	}
	if err := validateAgentNATSDeviceCertificateRenewalStageAck(ack); err != nil {
		return agentNATSDeviceCertificateRenewalStageAck{}, err
	}
	return ack, nil
}

// requestEndpointDeviceCertificateRenewalNATS stages a CSR using only the
// authenticated per-device NATS session. The durable key/CSR files remain the
// retry source; Server staging is idempotent for the same CSR and active leaf.
func (c *Client) requestEndpointDeviceCertificateRenewalNATS(
	ctx context.Context, csrPEM []byte,
) (endpointDeviceCertificateRenewalResponse, error) {
	var result endpointDeviceCertificateRenewalResponse
	if c == nil || ctx == nil {
		return result, errors.New("Agent and context are required for NATS device-certificate renewal")
	}
	if c.deviceCertificateRenewalNATSOverride != nil {
		return c.deviceCertificateRenewalNATSOverride(ctx, c, csrPEM)
	}
	if !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) {
		return result, errors.New("NATS device-certificate renewal device identity is invalid")
	}
	if len(csrPEM) == 0 || len(csrPEM) > maxDeviceCSRBytes {
		return result, errors.New("NATS device-certificate renewal CSR is empty or oversized")
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return result, errors.New("Agent NATS renewal transport is unavailable; staged CSR and key remain protected for retry")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return result, fmt.Errorf("create NATS device-certificate renewal message ID: %w", err)
	}
	request := agentNATSDeviceCertificateRenewalStageRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateRenewalStageRequestType,
		MessageID: messageID,
		DeviceID: c.cfg.DeviceID,
		CSRPEM: string(csrPEM),
		RequestedAt: time.Now().UTC(),
	}
	payload, err := encodeAgentNATSDeviceCertificateRenewalStageRequest(request)
	if err != nil {
		return result, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, agentNATSDeviceCertificateRenewalStageTimeout)
	defer cancel()
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	responsePayload, err := c.natsRuntime.Request(requestCtx, subject, payload)
	if err != nil {
		return result, fmt.Errorf("send device-certificate renewal request over NATS: %w", err)
	}
	ack, err := decodeAgentNATSDeviceCertificateRenewalStageAck(responsePayload)
	if err != nil {
		return result, err
	}
	if ack.MessageID != request.MessageID || ack.DeviceID != request.DeviceID {
		return result, errors.New("Server NATS device-certificate renewal acknowledgement does not match the request")
	}
	if !ack.Accepted {
		return result, &agentNATSDeviceCertificateRenewalStageError{
			StatusCode: ack.HTTPStatus,
			Code: ack.Error,
		}
	}
	return *ack.Response, nil
}
