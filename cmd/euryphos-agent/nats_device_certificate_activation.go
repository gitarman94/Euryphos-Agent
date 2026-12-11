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
	agentNATSDeviceCertificateActivationRequestType = "device_certificate_activation_request"
	agentNATSDeviceCertificateActivationAckType = "device_certificate_activation_ack"
	agentNATSDeviceCertificateActivationTimeout = 10 * time.Second
	agentNATSDeviceCertificateActivationProofDomain = "EURYPHOS-DEVICE-CERTIFICATE-ACTIVATION-V1"
)

type agentNATSDeviceCertificateActivationRequest struct {
	ProtocolVersion int `json:"protocol_version"`
	Type string `json:"type"`
	MessageID string `json:"message_id"`
	DeviceID string `json:"device_id"`
	RotationID string `json:"rotation_id"`
	RequestedAt time.Time `json:"requested_at"`
	ProofSignature string `json:"proof_signature"`
}

type agentNATSDeviceCertificateActivationAck struct {
	ProtocolVersion int `json:"protocol_version"`
	Type string `json:"type"`
	MessageID string `json:"message_id"`
	DeviceID string `json:"device_id"`
	Accepted bool `json:"accepted"`
	HTTPStatus int `json:"http_status"`
	Response *endpointDeviceCertificateRotationAPIResponse `json:"response,omitempty"`
	Error string `json:"error,omitempty"`
}

type agentNATSDeviceCertificateActivationError struct {
	StatusCode int
	Code string
}

func (e *agentNATSDeviceCertificateActivationError) Error() string {
	if e == nil { return "NATS device-certificate activation was rejected" }
	return fmt.Sprintf("Server rejected NATS device-certificate activation with status %d: %s", e.StatusCode, e.Code)
}

func agentNATSDeviceCertificateActivationProofMessage(request agentNATSDeviceCertificateActivationRequest) []byte {
	return []byte(strings.Join([]string{
		agentNATSDeviceCertificateActivationProofDomain,
		request.DeviceID,
		request.RotationID,
		request.MessageID,
		request.RequestedAt.UTC().Format(time.RFC3339Nano),
	}, "\n"))
}

func validateAgentNATSDeviceCertificateActivationRequest(request agentNATSDeviceCertificateActivationRequest) error {
	if request.ProtocolVersion != agentNATSWorkMessageVersion ||
		request.Type != agentNATSDeviceCertificateActivationRequestType ||
		!agentNATSResultUUIDPattern.MatchString(request.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(request.DeviceID) ||
		!validEndpointCertificateRotationID(request.RotationID) ||
		request.RequestedAt.IsZero() ||
		len(request.ProofSignature) == 0 || len(request.ProofSignature) > 2048 {
		return errors.New("NATS device-certificate activation request has an unsupported version or invalid identity")
	}
	signature, err := base64.StdEncoding.DecodeString(request.ProofSignature)
	if err != nil || len(signature) == 0 || len(signature) > 1024 {
		return errors.New("NATS device-certificate activation proof signature is malformed")
	}
	return nil
}

func encodeAgentNATSDeviceCertificateActivationRequest(request agentNATSDeviceCertificateActivationRequest) ([]byte, error) {
	if err := validateAgentNATSDeviceCertificateActivationRequest(request); err != nil { return nil, err }
	payload, err := json.Marshal(request)
	if err != nil { return nil, fmt.Errorf("encode NATS device-certificate activation request: %w", err) }
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return nil, errors.New("NATS device-certificate activation request is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSDeviceCertificateActivationRequest(payload []byte) (agentNATSDeviceCertificateActivationRequest, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return agentNATSDeviceCertificateActivationRequest{}, errors.New("NATS device-certificate activation request is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request agentNATSDeviceCertificateActivationRequest
	if err := decoder.Decode(&request); err != nil {
		return agentNATSDeviceCertificateActivationRequest{}, errors.New("NATS device-certificate activation request is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSDeviceCertificateActivationRequest{}, errors.New("NATS device-certificate activation request contains trailing JSON")
	}
	if err := validateAgentNATSDeviceCertificateActivationRequest(request); err != nil {
		return agentNATSDeviceCertificateActivationRequest{}, err
	}
	return request, nil
}

func validAgentNATSDeviceCertificateActivationFingerprint(value string) bool {
	if len(value) != 64 { return false }
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validateAgentNATSDeviceCertificateActivationAck(ack agentNATSDeviceCertificateActivationAck) error {
	if ack.ProtocolVersion != agentNATSWorkMessageVersion ||
		ack.Type != agentNATSDeviceCertificateActivationAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return errors.New("NATS device-certificate activation acknowledgement has invalid identity or status")
	}
	if ack.Accepted {
		response := ack.Response
		if ack.Error != "" || response == nil || response.Status != "activated" ||
			response.DeviceID != ack.DeviceID || !validEndpointCertificateRotationID(response.RotationID) ||
			!validAgentNATSDeviceCertificateActivationFingerprint(response.FingerprintSHA256) {
			return errors.New("positive NATS device-certificate activation acknowledgement is incomplete")
		}
		deadline, err := time.Parse(time.RFC3339Nano, response.RollbackDeadline)
		if err != nil || deadline.IsZero() {
			return errors.New("positive NATS device-certificate activation acknowledgement has an invalid rollback deadline")
		}
	} else if ack.Response != nil || ack.Error == "" || len(ack.Error) > 128 {
		return errors.New("negative NATS device-certificate activation acknowledgement has invalid fields")
	}
	return nil
}

func encodeAgentNATSDeviceCertificateActivationAck(ack agentNATSDeviceCertificateActivationAck) ([]byte, error) {
	if err := validateAgentNATSDeviceCertificateActivationAck(ack); err != nil { return nil, err }
	payload, err := json.Marshal(ack)
	if err != nil { return nil, fmt.Errorf("encode NATS device-certificate activation acknowledgement: %w", err) }
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return nil, errors.New("NATS device-certificate activation acknowledgement is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSDeviceCertificateActivationAck(payload []byte) (agentNATSDeviceCertificateActivationAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return agentNATSDeviceCertificateActivationAck{}, errors.New("NATS device-certificate activation acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSDeviceCertificateActivationAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSDeviceCertificateActivationAck{}, errors.New("NATS device-certificate activation acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSDeviceCertificateActivationAck{}, errors.New("NATS device-certificate activation acknowledgement contains trailing JSON")
	}
	if err := validateAgentNATSDeviceCertificateActivationAck(ack); err != nil { return agentNATSDeviceCertificateActivationAck{}, err }
	return ack, nil
}

// requestEndpointDeviceCertificateActivationNATS proves possession of the
// staged replacement key over the existing authenticated per-device NATS
// session. The active local identity is not switched until the Server ACKs.
func (c *Client) requestEndpointDeviceCertificateActivationNATS(
	ctx context.Context, config Config, rotationID string,
) (endpointDeviceCertificateRotationAPIResponse, error) {
	var result endpointDeviceCertificateRotationAPIResponse
	if c == nil || ctx == nil || !agentNATSResultUUIDPattern.MatchString(config.DeviceID) ||
		config.DeviceID != c.cfg.DeviceID || !validEndpointCertificateRotationID(rotationID) {
		return result, errors.New("NATS device-certificate activation identity is incomplete or mismatched")
	}
	keyPEM, keyExists, err := inspectProtectedIdentityFile(config.DevicePrivateKeyFile, maxDevicePrivateKeyBytes)
	if err != nil || !keyExists {
		return result, errors.New("protected staged endpoint private key is unavailable for NATS activation")
	}
	chainPEM, chainExists, err := inspectProtectedIdentityFile(config.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
	if err != nil || !chainExists {
		return result, errors.New("protected staged endpoint certificate is unavailable for NATS activation")
	}
	privateKey, err := parseEndpointPrivateKey(keyPEM)
	if err != nil {
		return result, fmt.Errorf("parse staged endpoint activation key: %w", err)
	}
	leaf, err := parseEndpointDeviceCertificateLeaf(chainPEM)
	if err != nil {
		return result, fmt.Errorf("parse staged endpoint activation certificate: %w", err)
	}
	certificateKey, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !certificateKey.Equal(&privateKey.PublicKey) {
		return result, errors.New("staged endpoint certificate does not match the activation private key")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return result, fmt.Errorf("create NATS device-certificate activation message ID: %w", err)
	}
	request := agentNATSDeviceCertificateActivationRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateActivationRequestType,
		MessageID: messageID,
		DeviceID: config.DeviceID,
		RotationID: rotationID,
		RequestedAt: time.Now().UTC(),
	}
	digest := sha256.Sum256(agentNATSDeviceCertificateActivationProofMessage(request))
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		return result, fmt.Errorf("sign NATS device-certificate activation proof: %w", err)
	}
	request.ProofSignature = base64.StdEncoding.EncodeToString(signature)
	payload, err := encodeAgentNATSDeviceCertificateActivationRequest(request)
	if err != nil { return result, err }

	if c.deviceCertificateActivationNATSOverride != nil {
		return c.deviceCertificateActivationNATSOverride(ctx, c, request)
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return result, errors.New("Agent NATS activation transport is unavailable; staged identity remains protected for retry")
	}
	requestCtx, cancel := context.WithTimeout(ctx, agentNATSDeviceCertificateActivationTimeout)
	defer cancel()
	subject := "euryphos.v1.devices." + config.DeviceID + ".results"
	responsePayload, err := c.natsRuntime.Request(requestCtx, subject, payload)
	if err != nil {
		return result, fmt.Errorf("send device-certificate activation proof over NATS: %w", err)
	}
	ack, err := decodeAgentNATSDeviceCertificateActivationAck(responsePayload)
	if err != nil { return result, err }
	if ack.MessageID != request.MessageID || ack.DeviceID != request.DeviceID {
		return result, errors.New("Server NATS device-certificate activation acknowledgement does not match the request")
	}
	if !ack.Accepted {
		return result, &agentNATSDeviceCertificateActivationError{StatusCode: ack.HTTPStatus, Code: ack.Error}
	}
	if ack.Response.RotationID != rotationID {
		return result, errors.New("Server NATS device-certificate activation response does not match the rotation")
	}
	return *ack.Response, nil
}
