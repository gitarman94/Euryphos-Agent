package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const testNATSDeviceID = "2d5a4f80-8d9e-4dc1-9b22-41b20e9a34c2"

func TestDecodeNATSBootstrapCertificateResponse(t *testing.T) {
	valid := natsBootstrapCertificateResponse{
		ProtocolVersion: natsBootstrapProtocolVersion,
		Status: "issued",
		DeviceID: testNATSDeviceID,
		CertificateChain: "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n",
		FingerprintSHA256: strings.Repeat("A", 64),
		SerialNumber: "01",
		IssuedAt: "2026-12-07T12:00:00Z",
		ExpiresAt: "2027-12-07T12:00:00Z",
	}
	payload, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeNATSBootstrapCertificateResponse(payload, testNATSDeviceID)
	if err != nil {
		t.Fatalf("decode valid certificate response: %v", err)
	}
	if decoded.CertificateChain != valid.CertificateChain || decoded.DeviceID != testNATSDeviceID {
		t.Fatalf("decoded certificate response differs: %+v", decoded)
	}

	if _, err := decodeNATSBootstrapCertificateResponse(payload, "3d5a4f80-8d9e-4dc1-9b22-41b20e9a34c2"); err == nil {
		t.Fatal("response for a different device identity was accepted")
	}
	badExpiry := valid
	badExpiry.ExpiresAt = badExpiry.IssuedAt
	badPayload, err := json.Marshal(badExpiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeNATSBootstrapCertificateResponse(badPayload, testNATSDeviceID); err == nil {
		t.Fatal("certificate expiry not after issuance was accepted")
	}
	unknown := strings.TrimSuffix(string(payload), "}") + `,"unexpected":true}`
	if _, err := decodeNATSBootstrapCertificateResponse([]byte(unknown), testNATSDeviceID); err == nil {
		t.Fatal("unknown response field was accepted")
	}
	if _, err := decodeNATSBootstrapCertificateResponse(append(payload, []byte("{}")...), testNATSDeviceID); err == nil {
		t.Fatal("trailing JSON response was accepted")
	}
}

func TestNATSBootstrapCertificateRequestIsBoundToDeviceAndToken(t *testing.T) {
	csr := []byte("-----BEGIN CERTIFICATE REQUEST-----\nZmFrZQ==\n-----END CERTIFICATE REQUEST-----\n")
	token := strings.Repeat("a", 64)
	payload, err := marshalNATSBootstrapCertificateRequest(testNATSDeviceID, token, csr)
	if err != nil {
		t.Fatalf("marshal valid NATS certificate request: %v", err)
	}
	var request natsBootstrapCertificateRequest
	if err := json.Unmarshal(payload, &request); err != nil {
		t.Fatal(err)
	}
	if request.ProtocolVersion != natsBootstrapProtocolVersion || request.Operation != "certificate" ||
		request.DeviceID != testNATSDeviceID || request.DeviceToken != token || request.CSRPEM != string(csr) {
		t.Fatalf("marshaled NATS certificate request is not bound to the expected identity: %+v", request)
	}
	if _, err := marshalNATSBootstrapCertificateRequest(testNATSDeviceID, strings.Repeat("A", 64), csr); err == nil {
		t.Fatal("uppercase device token was accepted")
	}
	if _, err := marshalNATSBootstrapCertificateRequest(testNATSDeviceID, strings.Repeat("a", 63), csr); err == nil {
		t.Fatal("short device token was accepted")
	}
	if _, err := marshalNATSBootstrapCertificateRequest("not-a-device-id", token, csr); err == nil {
		t.Fatal("invalid device UUID was accepted")
	}
	if _, err := marshalNATSBootstrapCertificateRequest(testNATSDeviceID, token, nil); err == nil {
		t.Fatal("empty CSR was accepted")
	}
}
