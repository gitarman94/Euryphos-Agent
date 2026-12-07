package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/agentstate"
)

func TestDecodeAgentNATSWorkAvailableRejectsMalformedAndUnknownFields(t *testing.T) {
	valid := agentNATSWorkAvailableMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSWorkAvailableType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		JobID: "22222222-2222-4222-8222-222222222222",
		DeviceID: "33333333-3333-4333-8333-333333333333",
		CreatedAt: time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC),
	}
	payload, err := json.Marshal(valid)
	if err != nil { t.Fatal(err) }
	decoded, err := decodeAgentNATSWorkAvailable(payload)
	if err != nil { t.Fatalf("decode valid work notification: %v", err) }
	if decoded.MessageID != valid.MessageID || decoded.JobID != valid.JobID ||
		decoded.DeviceID != valid.DeviceID || !decoded.CreatedAt.Equal(valid.CreatedAt) {
		t.Fatalf("decoded notification = %+v, want %+v", decoded, valid)
	}

	unknown := strings.TrimSuffix(string(payload), "}") + `,"extra":true}`
	if _, err := decodeAgentNATSWorkAvailable([]byte(unknown)); err == nil {
		t.Fatal("unknown field was accepted")
	}
	if _, err := decodeAgentNATSWorkAvailable(append(append([]byte(nil), payload...), []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
	if _, err := decodeAgentNATSWorkAvailable(make([]byte, agentNATSWorkMessageMaxBytes+1)); err == nil {
		t.Fatal("oversized notification was accepted")
	}
	valid.ProtocolVersion++
	invalidVersion, _ := json.Marshal(valid)
	if _, err := decodeAgentNATSWorkAvailable(invalidVersion); err == nil {
		t.Fatal("unsupported protocol version was accepted")
	}
}

func TestPersistAgentNATSWorkAvailableBeforeReceiptAndDeduplicate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-inbox.db")
	key := bytes.Repeat([]byte{0x63}, 32)
	journal, err := agentstate.Open(path, key)
	if err != nil { t.Fatal(err) }
	defer journal.Close()

	deviceID := "33333333-3333-4333-8333-333333333333"
	message := agentNATSWorkAvailableMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSWorkAvailableType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		JobID: "22222222-2222-4222-8222-222222222222",
		DeviceID: deviceID,
		CreatedAt: time.Date(2026, 12, 7, 18, 1, 0, 0, time.UTC),
	}
	payload, err := json.Marshal(message)
	if err != nil { t.Fatal(err) }
	client := &Client{cfg: Config{DeviceID: deviceID}, journal: journal}
	subject := "euryphos.v1.devices." + deviceID + ".work.available"
	receivedAt := time.Date(2026, 12, 7, 18, 1, 1, 0, time.UTC)

	receiptPayload, inserted, err := persistAgentNATSWorkAvailable(client, subject, payload, receivedAt)
	if err != nil { t.Fatalf("persist notification: %v", err) }
	if !inserted { t.Fatal("first notification was not inserted") }
	receipt, err := decodeAgentNATSWorkReceipt(receiptPayload)
	if err != nil { t.Fatalf("decode receipt after persistence: %v", err) }
	if receipt.MessageID != message.MessageID || receipt.JobID != message.JobID ||
		receipt.DeviceID != deviceID || !receipt.ReceivedAt.Equal(receivedAt) {
		t.Fatalf("receipt = %+v, does not match persisted notification", receipt)
	}

	duplicateReceipt, inserted, err := persistAgentNATSWorkAvailable(client, subject, payload, receivedAt.Add(time.Second))
	if err != nil { t.Fatalf("persist duplicate notification: %v", err) }
	if inserted { t.Fatal("duplicate notification was inserted twice") }
	duplicate, err := decodeAgentNATSWorkReceipt(duplicateReceipt)
	if err != nil { t.Fatalf("decode duplicate receipt: %v", err) }
	if duplicate.MessageID != receipt.MessageID || duplicate.JobID != receipt.JobID || duplicate.DeviceID != receipt.DeviceID {
		t.Fatalf("duplicate receipt does not identify the original notification: %+v", duplicate)
	}

	var stored agentNATSWorkAvailableMessage
	found, err := journal.GetJSON(agentNATSInboxKeyPrefix+message.MessageID, &stored)
	if err != nil || !found { t.Fatalf("stored inbox message missing: found=%t err=%v", found, err) }
	if stored != message { t.Fatalf("stored message = %+v, want %+v", stored, message) }

	conflict := message
	conflict.JobID = "44444444-4444-4444-8444-444444444444"
	conflictPayload, _ := json.Marshal(conflict)
	if _, inserted, err := persistAgentNATSWorkAvailable(client, subject, conflictPayload, receivedAt); err == nil || inserted {
		t.Fatalf("same message ID with conflicting content = inserted %t, err %v; want rejection", inserted, err)
	}
}

func TestPersistAgentNATSWorkAvailableRejectsForeignDeviceAndSubject(t *testing.T) {
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "agent-inbox-scope.db"), bytes.Repeat([]byte{0x64}, 32))
	if err != nil { t.Fatal(err) }
	defer journal.Close()
	deviceID := "33333333-3333-4333-8333-333333333333"
	message := agentNATSWorkAvailableMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSWorkAvailableType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		JobID: "22222222-2222-4222-8222-222222222222",
		DeviceID: "44444444-4444-4444-8444-444444444444",
		CreatedAt: time.Now().UTC(),
	}
	payload, _ := json.Marshal(message)
	client := &Client{cfg: Config{DeviceID: deviceID}, journal: journal}
	receivedAt := time.Now().UTC()
	if _, _, err := persistAgentNATSWorkAvailable(client, "euryphos.v1.devices."+deviceID+".work.available", payload, receivedAt); err == nil {
		t.Fatal("foreign device notification was accepted")
	}
	message.DeviceID = deviceID
	payload, _ = json.Marshal(message)
	if _, _, err := persistAgentNATSWorkAvailable(client, "euryphos.v1.devices."+deviceID+".work.other", payload, receivedAt); err == nil {
		t.Fatal("notification from an unexpected subject was accepted")
	}
	keys, err := journal.KeysWithPrefix(agentNATSInboxKeyPrefix)
	if err != nil { t.Fatal(err) }
	if len(keys) != 0 { t.Fatalf("invalid notification created inbox entries: %v", keys) }
}

func TestNATSInboxSnapshotDoesNotClearMessagesReceivedLater(t *testing.T) {
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "agent-inbox-snapshot.db"), bytes.Repeat([]byte{0x65}, 32))
	if err != nil { t.Fatal(err) }
	defer journal.Close()
	deviceID := "33333333-3333-4333-8333-333333333333"
	client := &Client{cfg: Config{DeviceID: deviceID}, journal: journal}
	makeNotification := func(messageID, jobID string) ([]byte, string) {
		message := agentNATSWorkAvailableMessage{
			ProtocolVersion: agentNATSWorkMessageVersion,
			Type: agentNATSWorkAvailableType,
			MessageID: messageID,
			JobID: jobID,
			DeviceID: deviceID,
			CreatedAt: time.Now().UTC(),
		}
		payload, marshalErr := json.Marshal(message)
		if marshalErr != nil { t.Fatal(marshalErr) }
		return payload, "euryphos.v1.devices." + deviceID + ".work.available"
	}
	firstPayload, subject := makeNotification("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
	if _, _, err := persistAgentNATSWorkAvailable(client, subject, firstPayload, time.Now().UTC()); err != nil { t.Fatal(err) }
	snapshot, err := client.natsInboxSnapshot()
	if err != nil { t.Fatal(err) }
	if len(snapshot) != 1 { t.Fatalf("snapshot has %d entries, want one", len(snapshot)) }

	secondPayload, _ := makeNotification("44444444-4444-4444-8444-444444444444", "55555555-5555-4555-8555-555555555555")
	if _, _, err := persistAgentNATSWorkAvailable(client, subject, secondPayload, time.Now().UTC()); err != nil { t.Fatal(err) }
	if err := client.clearNATSInboxSnapshot(snapshot); err != nil { t.Fatal(err) }
	remaining, err := client.natsInboxSnapshot()
	if err != nil { t.Fatal(err) }
	if len(remaining) != 1 || remaining[0] != agentNATSInboxKeyPrefix+"44444444-4444-4444-8444-444444444444" {
		t.Fatalf("clearing the original snapshot removed or retained the wrong messages: %v", remaining)
	}
}

func TestSleepAgentContextOrNATSWorkWakesEarly(t *testing.T) {
	wake := make(chan struct{}, 1)
	wake <- struct{}{}
	if !sleepAgentContextOrNATSWork(make(chan struct{}), wake, time.Hour) {
		t.Fatal("NATS work event did not wake the Agent")
	}
	ctxDone := make(chan struct{})
	close(ctxDone)
	if sleepAgentContextOrNATSWork(ctxDone, make(chan struct{}), time.Second) {
		t.Fatal("cancelled Agent service continued sleeping")
	}
}
