package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	agentNATSDeviceCertificateRotationControlRequestType = "device_certificate_rotation_control_request"
	agentNATSDeviceCertificateRotationControlAckType     = "device_certificate_rotation_control_ack"
	agentNATSDeviceCertificateRotationControlTimeout     = 10 * time.Second
	maxAgentNATSDeviceCertificateRotationControlBytes    = 16 << 10
)

type agentNATSDeviceCertificateRotationControlRequest struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	DeviceID        string    `json:"device_id"`
	Operation       string    `json:"operation"`
	RotationID      string    `json:"rotation_id"`
	Reason          string    `json:"reason,omitempty"`
	RequestedAt     time.Time `json:"requested_at"`
	ProofSignature  string    `json:"proof_signature"`
}

type agentNATSDeviceCertificateRotationControlResult struct {
	Status            string `json:"status"`
	DeviceID          string `json:"device_id"`
	RotationID        string `json:"rotation_id"`
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
	RollbackDeadline  string `json:"rollback_deadline,omitempty"`
	Idempotent        bool   `json:"idempotent"`
}

type agentNATSDeviceCertificateRotationControlAck struct {
	ProtocolVersion int                                               `json:"protocol_version"`
	Type            string                                            `json:"type"`
	MessageID       string                                            `json:"message_id"`
	DeviceID        string                                            `json:"device_id"`
	Operation       string                                            `json:"operation"`
	Accepted        bool                                              `json:"accepted"`
	HTTPStatus      int                                               `json:"http_status"`
	Response        *agentNATSDeviceCertificateRotationControlResult `json:"response,omitempty"`
	Error           string                                            `json:"error,omitempty"`
}

type agentNATSDeviceCertificateRotationControlError struct {
	StatusCode int
	Code       string
}

func (e *agentNATSDeviceCertificateRotationControlError) Error() string {
	if e == nil {
		return "NATS device-certificate rotation control was rejected"
	}
	return fmt.Sprintf("Server rejected NATS device-certificate rotation control with status %d: %s", e.StatusCode, e.Code)
}

func validateAgentNATSDeviceCertificateRotationControlRequest(request agentNATSDeviceCertificateRotationControlRequest) error {
	if request.ProtocolVersion != agentNATSWorkMessageVersion ||
		request.Type != agentNATSDeviceCertificateRotationControlRequestType ||
		!agentNATSResultUUIDPattern.MatchString(request.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(request.DeviceID) ||
		!validEndpointCertificateRotationID(request.RotationID) ||
		request.RequestedAt.IsZero() ||
		strings.TrimSpace(request.ProofSignature) != request.ProofSignature ||
		len(request.ProofSignature) == 0 || len(request.ProofSignature) > 256 {
		return errors.New("NATS device-certificate rotation request has an unsupported version or invalid identity")
	}
	switch request.Operation {
	case "activation", "rollback", "finalize":
	default:
		return errors.New("NATS device-certificate rotation operation is unsupported")
	}
	if len(request.Reason) > 512 || strings.TrimSpace(request.Reason) != request.Reason ||
		strings.ContainsAny(request.Reason, "\r\n\x00") {
		return errors.New("NATS device-certificate rotation reason is invalid")
	}
	if request.Operation != "rollback" && request.Reason != "" {
		return errors.New("NATS device-certificate rotation reason is only valid for rollback")
	}
	signature, err := base64.RawStdEncoding.DecodeString(request.ProofSignature)
	if err != nil || len(signature) < 64 || len(signature) > 128 {
		return errors.New("NATS device-certificate rotation proof signature is malformed")
	}
	return nil
}

func agentNATSDeviceCertificateRotationProofPayload(request agentNATSDeviceCertificateRotationControlRequest) []byte {
	fields := []string{
		"euryphos:nats:device-certificate-rotation:v1",
		fmt.Sprint(request.ProtocolVersion),
		request.Type,
		request.MessageID,
		request.DeviceID,
		request.Operation,
		request.RotationID,
		request.Reason,
		request.RequestedAt.UTC().Format(time.RFC3339Nano),
	}
	return []byte(strings.Join(fields, "\n"))
}

func signAgentNATSDeviceCertificateRotationControlRequest(
	request agentNATSDeviceCertificateRotationControlRequest,
	privateKeyPEM []byte,
) (agentNATSDeviceCertificateRotationControlRequest, error) {
	if privateKey := strings.TrimSpace(string(privateKeyPEM)); privateKey == "" {
		return request, errors.New("NATS device-certificate rotation proof private key is required")
	}
	privateKey, err := parseEndpointPrivateKey(privateKeyPEM)
	if err != nil {
		return request, fmt.Errorf("parse protected NATS device-certificate rotation proof key: %w", err)
	}
	if privateKey.Curve == nil || privateKey.Curve.Params().Name != "P-256" {
		return request, errors.New("NATS device-certificate rotation proof key must use ECDSA P-256")
	}
	if request.ProtocolVersion != agentNATSWorkMessageVersion ||
		request.Type != agentNATSDeviceCertificateRotationControlRequestType ||
		!agentNATSResultUUIDPattern.MatchString(request.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(request.DeviceID) ||
		!validEndpointCertificateRotationID(request.RotationID) ||
		request.RequestedAt.IsZero() {
		return request, errors.New("NATS device-certificate rotation proof request identity is invalid")
	}
	switch request.Operation {
	case "activation", "rollback", "finalize":
	default:
		return request, errors.New("NATS device-certificate rotation proof operation is unsupported")
	}
	if len(request.Reason) > 512 || strings.TrimSpace(request.Reason) != request.Reason ||
		strings.ContainsAny(request.Reason, "\r\n\x00") ||
		(request.Operation != "rollback" && request.Reason != "") {
		return request, errors.New("NATS device-certificate rotation proof reason is invalid")
	}
	digest := sha256.Sum256(agentNATSDeviceCertificateRotationProofPayload(request))
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		return request, fmt.Errorf("sign NATS device-certificate rotation proof: %w", err)
	}
	request.ProofSignature = base64.RawStdEncoding.EncodeToString(signature)
	if err := validateAgentNATSDeviceCertificateRotationControlRequest(request); err != nil {
		return request, err
	}
	return request, nil
}

func encodeAgentNATSDeviceCertificateRotationControlRequest(request agentNATSDeviceCertificateRotationControlRequest) ([]byte, error) {
	if err := validateAgentNATSDeviceCertificateRotationControlRequest(request); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("encode NATS device-certificate rotation control request: %w", err)
	}
	if len(payload) == 0 || len(payload) > maxAgentNATSDeviceCertificateRotationControlBytes {
		return nil, errors.New("NATS device-certificate rotation control request is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSDeviceCertificateRotationControlRequest(payload []byte) (agentNATSDeviceCertificateRotationControlRequest, error) {
	if len(payload) == 0 || len(payload) > maxAgentNATSDeviceCertificateRotationControlBytes {
		return agentNATSDeviceCertificateRotationControlRequest{}, errors.New("NATS device-certificate rotation control request is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request agentNATSDeviceCertificateRotationControlRequest
	if err := decoder.Decode(&request); err != nil {
		return agentNATSDeviceCertificateRotationControlRequest{}, errors.New("NATS device-certificate rotation control request is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSDeviceCertificateRotationControlRequest{}, errors.New("NATS device-certificate rotation control request contains trailing JSON")
	}
	if err := validateAgentNATSDeviceCertificateRotationControlRequest(request); err != nil {
		return agentNATSDeviceCertificateRotationControlRequest{}, err
	}
	return request, nil
}

func validAgentNATSDeviceCertificateRotationFingerprint(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validateAgentNATSDeviceCertificateRotationControlAck(ack agentNATSDeviceCertificateRotationControlAck) error {
	if ack.ProtocolVersion != agentNATSWorkMessageVersion ||
		ack.Type != agentNATSDeviceCertificateRotationControlAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return errors.New("NATS device-certificate rotation acknowledgement has invalid identity or status")
	}
	switch ack.Operation {
	case "activation", "rollback", "finalize":
	default:
		return errors.New("NATS device-certificate rotation acknowledgement operation is invalid")
	}
	if ack.Accepted {
		expectedStatus := map[string]string{
			"activation": "activated",
			"rollback":   "rolled_back",
			"finalize":   "finalized",
		}[ack.Operation]
		if ack.Error != "" || ack.Response == nil ||
			ack.Response.Status != expectedStatus ||
			ack.Response.DeviceID != ack.DeviceID ||
			!validEndpointCertificateRotationID(ack.Response.RotationID) {
			return errors.New("positive NATS device-certificate rotation acknowledgement is incomplete")
		}
		if ack.Operation == "activation" {
			if !validAgentNATSDeviceCertificateRotationFingerprint(ack.Response.FingerprintSHA256) {
				return errors.New("NATS device-certificate activation acknowledgement has an invalid fingerprint")
			}
			deadline, err := time.Parse(time.RFC3339Nano, ack.Response.RollbackDeadline)
			if err != nil || deadline.IsZero() {
				return errors.New("NATS device-certificate activation acknowledgement has an invalid rollback deadline")
			}
		}
	} else if ack.Response != nil || ack.Error == "" || len(ack.Error) > 128 {
		return errors.New("negative NATS device-certificate rotation acknowledgement is incomplete")
	}
	return nil
}

func encodeAgentNATSDeviceCertificateRotationControlAck(ack agentNATSDeviceCertificateRotationControlAck) ([]byte, error) {
	if err := validateAgentNATSDeviceCertificateRotationControlAck(ack); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(ack)
	if err != nil {
		return nil, fmt.Errorf("encode NATS device-certificate rotation acknowledgement: %w", err)
	}
	if len(payload) == 0 || len(payload) > maxAgentNATSDeviceCertificateRotationControlBytes {
		return nil, errors.New("NATS device-certificate rotation acknowledgement is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSDeviceCertificateRotationControlAck(payload []byte) (agentNATSDeviceCertificateRotationControlAck, error) {
	if len(payload) == 0 || len(payload) > maxAgentNATSDeviceCertificateRotationControlBytes {
		return agentNATSDeviceCertificateRotationControlAck{}, errors.New("NATS device-certificate rotation acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSDeviceCertificateRotationControlAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSDeviceCertificateRotationControlAck{}, errors.New("NATS device-certificate rotation acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSDeviceCertificateRotationControlAck{}, errors.New("NATS device-certificate rotation acknowledgement contains trailing JSON")
	}
	if err := validateAgentNATSDeviceCertificateRotationControlAck(ack); err != nil {
		return agentNATSDeviceCertificateRotationControlAck{}, err
	}
	return ack, nil
}

func (c *Client) requestEndpointDeviceCertificateRotationNATS(
	ctx context.Context,
	operation, rotationID, reason string,
	proofKeyPEM []byte,
) (endpointDeviceCertificateRotationAPIResponse, error) {
	var result endpointDeviceCertificateRotationAPIResponse
	if c == nil || ctx == nil {
		return result, errors.New("Agent and context are required for NATS device-certificate rotation")
	}
	if c.deviceCertificateRotationNATSOverride != nil {
		return c.deviceCertificateRotationNATSOverride(ctx, c, operation, rotationID, reason, proofKeyPEM)
	}
	if !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) ||
		!validEndpointCertificateRotationID(rotationID) {
		return result, errors.New("NATS device-certificate rotation identity is invalid")
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return result, errors.New("Agent NATS rotation transport is unavailable; protected rotation state remains for retry")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return result, fmt.Errorf("create NATS device-certificate rotation message ID: %w", err)
	}
	request := agentNATSDeviceCertificateRotationControlRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type:            agentNATSDeviceCertificateRotationControlRequestType,
		MessageID:       messageID,
		DeviceID:        c.cfg.DeviceID,
		Operation:       operation,
		RotationID:      rotationID,
		Reason:          reason,
		RequestedAt:     time.Now().UTC(),
	}
	request, err = signAgentNATSDeviceCertificateRotationControlRequest(request, proofKeyPEM)
	if err != nil {
		return result, err
	}
	payload, err := encodeAgentNATSDeviceCertificateRotationControlRequest(request)
	if err != nil {
		return result, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, agentNATSDeviceCertificateRotationControlTimeout)
	defer cancel()
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	responsePayload, err := c.natsRuntime.Request(requestCtx, subject, payload)
	if err != nil {
		return result, fmt.Errorf("send device-certificate rotation %s request over NATS: %w", operation, err)
	}
	ack, err := decodeAgentNATSDeviceCertificateRotationControlAck(responsePayload)
	if err != nil {
		return result, err
	}
	if ack.MessageID != request.MessageID || ack.DeviceID != request.DeviceID || ack.Operation != request.Operation ||
		(ack.Accepted && ack.Response.RotationID != request.RotationID) {
		return result, errors.New("Server NATS device-certificate rotation acknowledgement does not match the request")
	}
	if !ack.Accepted {
		return result, &agentNATSDeviceCertificateRotationControlError{
			StatusCode: ack.HTTPStatus,
			Code:       ack.Error,
		}
	}
	result.Status = ack.Response.Status
	result.DeviceID = ack.Response.DeviceID
	result.RotationID = ack.Response.RotationID
	result.FingerprintSHA256 = ack.Response.FingerprintSHA256
	result.RollbackDeadline = ack.Response.RollbackDeadline
	result.Idempotent = ack.Response.Idempotent
	return result, nil
}
