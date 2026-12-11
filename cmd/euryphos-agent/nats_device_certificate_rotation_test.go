package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func validAgentNATSDeviceCertificateRotationControlRequest() agentNATSDeviceCertificateRotationControlRequest {
	return agentNATSDeviceCertificateRotationControlRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateRotationControlRequestType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		DeviceID: "22222222-2222-4222-8222-222222222222",
		Operation: "activation",
		RotationID: "33333333-3333-4333-8333-333333333333",
		RequestedAt: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC),
		ProofSignature: base64.RawStdEncoding.EncodeToString(make([]byte, 70)),
	}
}

func validAgentNATSDeviceCertificateRotationControlAck() agentNATSDeviceCertificateRotationControlAck {
	request := validAgentNATSDeviceCertificateRotationControlRequest()
	return agentNATSDeviceCertificateRotationControlAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateRotationControlAckType,
		MessageID: request.MessageID,
		DeviceID: request.DeviceID,
		Operation: "activation",
		Accepted: true,
		HTTPStatus: 200,
		Response: &agentNATSDeviceCertificateRotationControlResult{
			Status: "activated",
			DeviceID: request.DeviceID,
			RotationID: request.RotationID,
			FingerprintSHA256: strings.Repeat("a", 64),
			RollbackDeadline: "2026-12-11T12:30:00Z",
		},
	}
}

func TestAgentNATSDeviceCertificateRotationControlContractIsStrict(t *testing.T) {
	request := validAgentNATSDeviceCertificateRotationControlRequest()
	payload, err := encodeAgentNATSDeviceCertificateRotationControlRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAgentNATSDeviceCertificateRotationControlRequest(payload)
	if err != nil || decoded != request {
		t.Fatalf("decoded request=%+v err=%v", decoded, err)
	}
	unknown := strings.TrimSuffix(string(payload), "}") + `,\"unexpected\":true}`
	if _, err := decodeAgentNATSDeviceCertificateRotationControlRequest([]byte(unknown)); err == nil {
		t.Fatal("unknown request field was accepted")
	}
	if _, err := decodeAgentNATSDeviceCertificateRotationControlRequest(append(payload, []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
	if _, err := decodeAgentNATSDeviceCertificateRotationControlRequest(make([]byte, maxAgentNATSDeviceCertificateRotationControlBytes+1)); err == nil {
		t.Fatal("oversized request was accepted")
	}
	invalid := request
	invalid.Operation = "activate"
	if _, err := encodeAgentNATSDeviceCertificateRotationControlRequest(invalid); err == nil {
		t.Fatal("unsupported operation was accepted")
	}
	invalid = request
	invalid.ProofSignature = "not-base64"
	if _, err := encodeAgentNATSDeviceCertificateRotationControlRequest(invalid); err == nil {
		t.Fatal("malformed proof signature was accepted")
	}

	ack := validAgentNATSDeviceCertificateRotationControlAck()
	ackPayload, err := encodeAgentNATSDeviceCertificateRotationControlAck(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err := decodeAgentNATSDeviceCertificateRotationControlAck(ackPayload)
	if err != nil || decodedAck.Response == nil || decodedAck.Response.Status != "activated" {
		t.Fatalf("decoded acknowledgement=%+v err=%v", decodedAck, err)
	}
	unknownAck := strings.TrimSuffix(string(ackPayload), "}") + `,\"unexpected\":true}`
	if _, err := decodeAgentNATSDeviceCertificateRotationControlAck([]byte(unknownAck)); err == nil {
		t.Fatal("unknown acknowledgement field was accepted")
	}
	if _, err := decodeAgentNATSDeviceCertificateRotationControlAck(append(ackPayload, []byte("{}")...)); err == nil {
		t.Fatal("trailing acknowledgement JSON was accepted")
	}
	negative := agentNATSDeviceCertificateRotationControlAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateRotationControlAckType,
		MessageID: request.MessageID,
		DeviceID: request.DeviceID,
		Operation: "rollback",
		Accepted: false,
		HTTPStatus: 409,
		Error: "device_certificate_rotation_overlap_expired",
	}
	if _, err := encodeAgentNATSDeviceCertificateRotationControlAck(negative); err != nil {
		t.Fatalf("encode negative acknowledgement: %v", err)
	}
	negative.Accepted = true
	if _, err := encodeAgentNATSDeviceCertificateRotationControlAck(negative); err == nil {
		t.Fatal("inconsistent negative acknowledgement was accepted")
	}
}

func TestAgentNATSDeviceCertificateRotationControlProofUsesExactProtectedKey(t *testing.T) {
	const deviceID = "22222222-2222-4222-8222-222222222222"
	privateKeyPEM, _, err := generateEndpointDeviceCSR(deviceID)
	if err != nil {
		t.Fatal(err)
	}
	request := validAgentNATSDeviceCertificateRotationControlRequest()
	signed, err := signAgentNATSDeviceCertificateRotationControlRequest(request, privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAgentNATSDeviceCertificateRotationControlRequest(signed); err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawStdEncoding.DecodeString(signed.ProofSignature)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := parseEndpointPrivateKey(privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(agentNATSDeviceCertificateRotationProofPayload(signed))
	publicKey := &privateKey.PublicKey
	if !ecdsa.VerifyASN1(publicKey, digest[:], signature) {
		t.Fatal("Agent proof signature does not verify against the protected P-256 key")
	}
	tampered := signed
	tampered.Reason = "tampered after signing"
	if err := validateAgentNATSDeviceCertificateRotationControlRequest(tampered); err != nil {
		t.Fatal(err)
	}
	tamperedDigest := sha256.Sum256(agentNATSDeviceCertificateRotationProofPayload(tampered))
	if ecdsa.VerifyASN1(publicKey, tamperedDigest[:], signature) {
		t.Fatal("proof signature remained valid after a signed field changed")
	}
	wrongKeyPEM, _, err := generateEndpointDeviceCSR(deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if bytesEqual, _ := func() (bool, error) { return string(privateKeyPEM) == string(wrongKeyPEM), nil }(); bytesEqual {
		t.Fatal("test generated identical proof keys")
	}
}
