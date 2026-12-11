package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func validAgentNATSDeviceCertificateRenewalStageRequest() agentNATSDeviceCertificateRenewalStageRequest {
	return agentNATSDeviceCertificateRenewalStageRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateRenewalStageRequestType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		DeviceID: "22222222-2222-4222-8222-222222222222",
		CSRPEM: "test-csr-payload",
		RequestedAt: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC),
	}
}

func validAgentNATSDeviceCertificateRenewalStageAck() agentNATSDeviceCertificateRenewalStageAck {
	request := validAgentNATSDeviceCertificateRenewalStageRequest()
	return agentNATSDeviceCertificateRenewalStageAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateRenewalStageAckType,
		MessageID: request.MessageID,
		DeviceID: request.DeviceID,
		Accepted: true,
		HTTPStatus: 201,
		Response: &endpointDeviceCertificateRenewalResponse{
			Status: "staged",
			DeviceID: request.DeviceID,
			RotationID: "33333333-3333-4333-8333-333333333333",
			CertificateChainPEM: "test-certificate-chain",
			FingerprintSHA256: strings.Repeat("a", 64),
			SerialNumber: "1234",
			PreviousFingerprintSHA256: strings.Repeat("b", 64),
			IssuedAt: "2026-12-11T12:00:00Z",
			ExpiresAt: "2027-12-11T12:00:00Z",
		},
	}
}

func TestAgentNATSDeviceCertificateRenewalStageContractIsStrict(t *testing.T) {
	request := validAgentNATSDeviceCertificateRenewalStageRequest()
	payload, err := encodeAgentNATSDeviceCertificateRenewalStageRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAgentNATSDeviceCertificateRenewalStageRequest(payload)
	if err != nil || decoded != request {
		t.Fatalf("decoded request=%+v err=%v", decoded, err)
	}
	unknown := strings.TrimSuffix(string(payload), "}") + `,"unexpected":true}`
	if _, err := decodeAgentNATSDeviceCertificateRenewalStageRequest([]byte(unknown)); err == nil {
		t.Fatal("unknown request field was accepted")
	}
	if _, err := decodeAgentNATSDeviceCertificateRenewalStageRequest(append(payload, []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
	if _, err := decodeAgentNATSDeviceCertificateRenewalStageRequest(make([]byte, agentNATSJobResultMaxBytes+1)); err == nil {
		t.Fatal("oversized request was accepted")
	}
	invalid := request
	invalid.DeviceID = "not-a-device-id"
	if _, err := encodeAgentNATSDeviceCertificateRenewalStageRequest(invalid); err == nil {
		t.Fatal("invalid device identity was accepted")
	}

	ack := validAgentNATSDeviceCertificateRenewalStageAck()
	ackPayload, err := encodeAgentNATSDeviceCertificateRenewalStageAck(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err := decodeAgentNATSDeviceCertificateRenewalStageAck(ackPayload)
	if err != nil || decodedAck.Response == nil ||
		decodedAck.Response.RotationID != ack.Response.RotationID {
		t.Fatalf("decoded acknowledgement=%+v err=%v", decodedAck, err)
	}
	unknownAck := strings.TrimSuffix(string(ackPayload), "}") + `,"unexpected":true}`
	if _, err := decodeAgentNATSDeviceCertificateRenewalStageAck([]byte(unknownAck)); err == nil {
		t.Fatal("unknown acknowledgement field was accepted")
	}
	if _, err := decodeAgentNATSDeviceCertificateRenewalStageAck(append(ackPayload, []byte("{}")...)); err == nil {
		t.Fatal("trailing acknowledgement JSON was accepted")
	}

	negative := agentNATSDeviceCertificateRenewalStageAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateRenewalStageAckType,
		MessageID: request.MessageID,
		DeviceID: request.DeviceID,
		Accepted: false,
		HTTPStatus: 409,
		Error: "device_certificate_renewal_not_due",
	}
	if _, err := encodeAgentNATSDeviceCertificateRenewalStageAck(negative); err != nil {
		t.Fatalf("encode negative acknowledgement: %v", err)
	}
	negative.Accepted = true
	if _, err := encodeAgentNATSDeviceCertificateRenewalStageAck(negative); err == nil {
		t.Fatal("inconsistent negative acknowledgement was accepted")
	}
}

func TestAgentNATSDeviceCertificateRenewalStagePreservesServerPolicyCode(t *testing.T) {
	client := &Client{
		cfg: Config{DeviceID: "22222222-2222-4222-8222-222222222222"},
		deviceCertificateRenewalNATSOverride: func(
			_ context.Context, _ *Client, _ []byte,
		) (endpointDeviceCertificateRenewalResponse, error) {
			return endpointDeviceCertificateRenewalResponse{}, &agentNATSDeviceCertificateRenewalStageError{
				StatusCode: 409,
				Code: "device_certificate_renewal_not_due",
			}
		},
	}
	_, err := client.requestEndpointDeviceCertificateRenewalNATS(context.Background(), []byte("csr"))
	var stageError *agentNATSDeviceCertificateRenewalStageError
	if !errors.As(err, &stageError) || stageError.Code != "device_certificate_renewal_not_due" {
		t.Fatalf("Server renewal policy code was not preserved: %v", err)
	}
}
