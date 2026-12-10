package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/agentstate"
)

func TestDecodeAgentNATSPolicySyncWakeRequiresStrictVersionedEnvelope(t *testing.T) {
	message := agentNATSPolicySyncWakeMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type:            agentNATSPolicySyncWakeType,
		MessageID:       "11111111-1111-4111-8111-111111111111",
		AssignmentID:    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		DeviceID:        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		Change:          "withdrawn",
		CreatedAt:       time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC),
	}
	payload, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAgentNATSPolicySyncWake(payload)
	if err != nil {
		t.Fatalf("decode valid Policy-sync wake: %v", err)
	}
	if decoded != message {
		t.Fatalf("decoded wake = %+v, want %+v", decoded, message)
	}
	unknown := bytes.TrimSuffix(payload, []byte("}"))
	unknown = append(unknown, []byte(`,"unexpected":true}`)...)
	if _, err := decodeAgentNATSPolicySyncWake(unknown); err == nil {
		t.Fatal("unknown Policy-sync wake field was accepted")
	}
	if _, err := decodeAgentNATSPolicySyncWake(append(append([]byte(nil), payload...), []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON after Policy-sync wake was accepted")
	}
	if _, err := decodeAgentNATSPolicySyncWake(nil); err == nil {
		t.Fatal("empty Policy-sync wake was accepted")
	}
	if _, err := decodeAgentNATSPolicySyncWake(bytes.Repeat([]byte("x"), agentNATSWorkMessageMaxBytes+1)); err == nil {
		t.Fatal("oversized Policy-sync wake was accepted")
	}
	invalid := message
	invalid.Change = "execute"
	if _, err := json.Marshal(invalid); err != nil {
		t.Fatal(err)
	}
	invalidPayload, _ := json.Marshal(invalid)
	if _, err := decodeAgentNATSPolicySyncWake(invalidPayload); err == nil {
		t.Fatal("unsupported Policy-sync wake change was accepted")
	}
}

func TestAgentNATSPolicySyncWakeReceiptBindsMessageAndDevice(t *testing.T) {
	message := agentNATSPolicySyncWakeMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type:            agentNATSPolicySyncWakeType,
		MessageID:       "11111111-1111-4111-8111-111111111111",
		AssignmentID:    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		DeviceID:        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		Change:          "assigned",
		CreatedAt:       time.Now().UTC(),
	}
	receivedAt := time.Now().UTC()
	payload, err := encodeAgentNATSPolicySyncWakeReceipt(message, receivedAt)
	if err != nil {
		t.Fatalf("encode Policy-sync wake receipt: %v", err)
	}
	var receipt agentNATSPolicySyncWakeReceipt
	if err := json.Unmarshal(payload, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.ProtocolVersion != agentNATSWorkMessageVersion ||
		receipt.Type != agentNATSPolicySyncWakeReceiptType ||
		receipt.MessageID != message.MessageID ||
		receipt.DeviceID != message.DeviceID ||
		!receipt.ReceivedAt.Equal(receivedAt) {
		t.Fatalf("receipt = %+v, message = %+v", receipt, message)
	}
	if _, err := encodeAgentNATSPolicySyncWakeReceipt(message, time.Time{}); err == nil {
		t.Fatal("receipt with zero receive time was accepted")
	}
	invalid := message
	invalid.AssignmentID = "not-a-uuid"
	if _, err := encodeAgentNATSPolicySyncWakeReceipt(invalid, receivedAt); err == nil {
		t.Fatal("receipt for invalid assignment identity was accepted")
	}
}

func TestAgentNATSPolicySyncWakeInboxSurvivesRestartAndIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-policy-wake.db")
	key := bytes.Repeat([]byte{0x5a}, 32)
	journal, err := agentstate.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	message := agentNATSPolicySyncWakeMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type:            agentNATSPolicySyncWakeType,
		MessageID:       "11111111-1111-4111-8111-111111111111",
		AssignmentID:    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		DeviceID:        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		Change:          "assigned",
		CreatedAt:       time.Now().UTC(),
	}
	keyName := agentNATSInboxKeyPrefix + message.MessageID
	if _, err := journal.PutJSONIfAbsent(keyName, message); err != nil {
		t.Fatalf("persist encrypted Policy-sync wake: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := agentstate.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var recovered agentNATSPolicySyncWakeMessage
	found, err := reopened.GetJSON(keyName, &recovered)
	if err != nil || !found {
		t.Fatalf("recover encrypted Policy-sync wake: found=%t err=%v", found, err)
	}
	if recovered != message {
		t.Fatalf("recovered wake = %+v, want %+v", recovered, message)
	}

	if _, err := reopened.PutJSONIfAbsent(keyName, message); err != nil {
		t.Fatalf("persist identical Policy-sync wake replay: %v", err)
	}
	var afterReplay agentNATSPolicySyncWakeMessage
	if found, err := reopened.GetJSON(keyName, &afterReplay); err != nil || !found {
		t.Fatalf("read inbox after duplicate event: found=%t err=%v", found, err)
	}
	if afterReplay != message {
		t.Fatalf("identical replay changed the persisted wake: %+v", afterReplay)
	}
	conflictingReplay := message
	conflictingReplay.Change = "withdrawn"
	if _, err := reopened.PutJSONIfAbsent(keyName, conflictingReplay); err == nil {
		t.Fatal("conflicting content reused an existing Policy-sync wake message ID")
	}
}
