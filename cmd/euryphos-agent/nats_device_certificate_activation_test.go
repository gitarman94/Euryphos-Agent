package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func validAgentNATSDeviceCertificateActivationRequest(t *testing.T) agentNATSDeviceCertificateActivationRequest {
	t.Helper()
	request := agentNATSDeviceCertificateActivationRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateActivationRequestType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		DeviceID: "22222222-2222-4222-8222-222222222222",
		RotationID: "33333333-3333-4333-8333-333333333333",
		RequestedAt: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC),
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(agentNATSDeviceCertificateActivationProofMessage(request))
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	request.ProofSignature = base64.StdEncoding.EncodeToString(signature)
	return request
}

func TestAgentNATSDeviceCertificateActivationContractIsStrict(t *testing.T) {
	request := validAgentNATSDeviceCertificateActivationRequest(t)
	payload, err := encodeAgentNATSDeviceCertificateActivationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAgentNATSDeviceCertificateActivationRequest(payload)
	if err != nil || decoded != request {
		t.Fatalf("decoded activation request=%+v err=%v", decoded, err)
	}
	unknown := strings.TrimSuffix(string(payload), "}") + `,"unexpected":true}`
	if _, err := decodeAgentNATSDeviceCertificateActivationRequest([]byte(unknown)); err == nil {
		t.Fatal("unknown request field was accepted")
	}
	if _, err := decodeAgentNATSDeviceCertificateActivationRequest(append(payload, []byte("{}")...)); err == nil {
		t.Fatal("trailing request JSON was accepted")
	}
	if _, err := decodeAgentNATSDeviceCertificateActivationRequest(make([]byte, agentNATSJobResultMaxBytes+1)); err == nil {
		t.Fatal("oversized request was accepted")
	}
	invalid := request
	invalid.ProofSignature = "not-base64"
	if _, err := encodeAgentNATSDeviceCertificateActivationRequest(invalid); err == nil {
		t.Fatal("malformed proof signature was accepted")
	}

	ack := agentNATSDeviceCertificateActivationAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateActivationAckType,
		MessageID: request.MessageID,
		DeviceID: request.DeviceID,
		Accepted: true,
		HTTPStatus: 200,
		Response: &endpointDeviceCertificateRotationAPIResponse{
			Status: "activated",
			DeviceID: request.DeviceID,
			RotationID: request.RotationID,
			FingerprintSHA256: strings.Repeat("a", 64),
			RollbackDeadline: "2026-12-11T12:30:00Z",
		},
	}
	ackPayload, err := encodeAgentNATSDeviceCertificateActivationAck(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err := decodeAgentNATSDeviceCertificateActivationAck(ackPayload)
	if err != nil || decodedAck.Response == nil ||
		decodedAck.Response.RotationID != request.RotationID {
		t.Fatalf("decoded activation acknowledgement=%+v err=%v", decodedAck, err)
	}
	unknownAck := strings.TrimSuffix(string(ackPayload), "}") + `,"unexpected":true}`
	if _, err := decodeAgentNATSDeviceCertificateActivationAck([]byte(unknownAck)); err == nil {
		t.Fatal("unknown acknowledgement field was accepted")
	}
	if _, err := decodeAgentNATSDeviceCertificateActivationAck(append(ackPayload, []byte("{}")...)); err == nil {
		t.Fatal("trailing acknowledgement JSON was accepted")
	}

	negative := agentNATSDeviceCertificateActivationAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceCertificateActivationAckType,
		MessageID: request.MessageID,
		DeviceID: request.DeviceID,
		Accepted: false,
		HTTPStatus: 401,
		Error: "replacement_certificate_proof_of_possession_required",
	}
	if _, err := encodeAgentNATSDeviceCertificateActivationAck(negative); err != nil {
		t.Fatalf("encode negative activation acknowledgement: %v", err)
	}
	negative.Accepted = true
	if _, err := encodeAgentNATSDeviceCertificateActivationAck(negative); err == nil {
		t.Fatal("inconsistent negative activation acknowledgement was accepted")
	}
}

func TestAgentNATSDeviceCertificateActivationProofBindsRequestIdentity(t *testing.T) {
	request := validAgentNATSDeviceCertificateActivationRequest(t)
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(agentNATSDeviceCertificateActivationProofMessage(request))
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&privateKey.PublicKey, digest[:], signature) {
		t.Fatal("fresh activation proof did not verify")
	}
	request.RotationID = "44444444-4444-4444-8444-444444444444"
	tamperedDigest := sha256.Sum256(agentNATSDeviceCertificateActivationProofMessage(request))
	if ecdsa.VerifyASN1(&privateKey.PublicKey, tamperedDigest[:], signature) {
		t.Fatal("activation proof remained valid after rotation identity changed")
	}
}
