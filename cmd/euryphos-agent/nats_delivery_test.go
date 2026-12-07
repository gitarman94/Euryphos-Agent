package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/agentstate"
)

func TestDecodeAgentNATSWorkAvailableRequiresStrictVersionedEnvelope(t *testing.T) {
	message := agentNATSWorkAvailableMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSWorkAvailableType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		JobID: "22222222-2222-4222-8222-222222222222",
		DeviceID: "33333333-3333-4333-8333-333333333333",
		CreatedAt: time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC),
	}
	payload, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAgentNATSWorkAvailable(payload)
	if err != nil {
		t.Fatalf("decode valid work notification: %v", err)
	}
	if decoded.MessageID != message.MessageID || decoded.JobID != message.JobID ||
		decoded.DeviceID != message.DeviceID || decoded.ProtocolVersion != message.ProtocolVersion {
		t.Fatalf("decoded notification = %+v, want %+v", decoded, message)
	}

	unknown := bytes.TrimSuffix(payload, []byte("}"))
	unknown = append(unknown, []byte(`,"unexpected":true}`)...)
	if _, err := decodeAgentNATSWorkAvailable(unknown); err == nil {
		t.Fatal("unknown notification field was accepted")
	}
	if _, err := decodeAgentNATSWorkAvailable(append(append([]byte(nil), payload...), []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
	if _, err := decodeAgentNATSWorkAvailable(nil); err == nil {
		t.Fatal("empty notification was accepted")
	}
	if _, err := decodeAgentNATSWorkAvailable(bytes.Repeat([]byte("x"), agentNATSWorkMessageMaxBytes+1)); err == nil {
		t.Fatal("oversized notification was accepted")
	}
}

func TestEncodeAgentNATSWorkReceiptBindsOriginalMessageIdentity(t *testing.T) {
	message := agentNATSWorkAvailableMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSWorkAvailableType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		JobID: "22222222-2222-4222-8222-222222222222",
		DeviceID: "33333333-3333-4333-8333-333333333333",
		CreatedAt: time.Now().UTC(),
	}
	encoded, err := encodeAgentNATSWorkReceipt(message, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var receipt agentNATSWorkReceipt
	if err := json.Unmarshal(encoded, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.ProtocolVersion != message.ProtocolVersion || receipt.Type != agentNATSWorkReceiptType ||
		receipt.MessageID != message.MessageID || receipt.JobID != message.JobID || receipt.DeviceID != message.DeviceID {
		t.Fatalf("receipt identity = %+v, work = %+v", receipt, message)
	}
	if _, err := encodeAgentNATSWorkReceipt(message, time.Time{}); err == nil {
		t.Fatal("receipt with zero receive time was accepted")
	}
}

func TestAgentNATSInboxSnapshotDoesNotDeleteMessagesArrivingDuringClaimPoll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-nats-inbox.db")
	key := bytes.Repeat([]byte{0x5a}, 32)
	journal, err := agentstate.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{journal: journal, natsWorkWake: make(chan struct{}, 1)}
	first := agentNATSWorkAvailableMessage{MessageID: "11111111-1111-4111-8111-111111111111"}
	second := agentNATSWorkAvailableMessage{MessageID: "22222222-2222-4222-8222-222222222222"}
	if _, err := journal.PutJSONIfAbsent(agentNATSInboxKeyPrefix+first.MessageID, first); err != nil {
		t.Fatal(err)
	}
	snapshot, err := client.natsInboxSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot) != 1 || snapshot[0] != agentNATSInboxKeyPrefix+first.MessageID {
		t.Fatalf("inbox snapshot = %v", snapshot)
	}
	// A concurrent NATS callback adds a second durable wake-up after the poll
	// snapshot was taken. Clearing the completed snapshot must preserve it.
	if _, err := journal.PutJSONIfAbsent(agentNATSInboxKeyPrefix+second.MessageID, second); err != nil {
		t.Fatal(err)
	}
	if err := client.clearNATSInboxSnapshot(snapshot); err != nil {
		t.Fatal(err)
	}
	var restored agentNATSWorkAvailableMessage
	if found, err := journal.GetJSON(agentNATSInboxKeyPrefix+first.MessageID, &restored); err != nil || found {
		t.Fatalf("processed snapshot message remains: found=%t err=%v", found, err)
	}
	if found, err := journal.GetJSON(agentNATSInboxKeyPrefix+second.MessageID, &restored); err != nil || !found {
		t.Fatalf("newer inbox message was lost: found=%t err=%v", found, err)
	}
	if restored.MessageID != second.MessageID {
		t.Fatalf("newer inbox message = %+v", restored)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAgentNATSInboxCleanupRejectsOtherJournalNamespaces(t *testing.T) {
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "agent-nats-inbox-prefix.db"), bytes.Repeat([]byte{0x6b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	client := &Client{journal: journal}
	if err := client.clearNATSInboxSnapshot([]string{"pending_job"}); err == nil {
		t.Fatal("NATS inbox cleanup deleted or accepted a non-inbox key")
	}
}

func TestSleepAgentContextOrNATSWorkWakesImmediatelyAndHonorsCancellation(t *testing.T) {
	wake := make(chan struct{}, 1)
	wake <- struct{}{}
	liveCtx, liveCancel := context.WithCancel(context.Background())
	defer liveCancel()
	if !sleepAgentContextOrNATSWork(liveCtx.Done(), wake, time.Hour) {
		t.Fatal("queued NATS work did not wake the Agent")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepAgentContextOrNATSWork(ctx.Done(), make(chan struct{}), time.Hour) {
		t.Fatal("cancelled Agent service continued waiting")
	}
}
