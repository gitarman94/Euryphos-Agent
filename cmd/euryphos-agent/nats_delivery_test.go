package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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


func TestAgentNATSJobResultEnvelopeAndAckAreStrictlyCorrelated(t *testing.T) {
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "44444444-4444-4444-8444-444444444444",
		Phase: "reporting",
		Status: "succeeded",
		Result: map[string]any{"updated": true},
		NATSResultMessageID: "11111111-1111-4111-8111-111111111111",
	}
	deviceID := "33333333-3333-4333-8333-333333333333"
	payload, err := encodeAgentNATSJobResult(pending, deviceID, time.Now().UTC())
	if err != nil {
		t.Fatalf("encode final NATS job result: %v", err)
	}
	var result agentNATSJobResultMessage
	if err := json.Unmarshal(payload, &result); err != nil {
		t.Fatal(err)
	}
	if result.MessageID != pending.NATSResultMessageID || result.JobID != pending.ID ||
		result.ClaimID != pending.ClaimID || result.DeviceID != deviceID ||
		result.Status != "succeeded" || result.Type != agentNATSJobResultType {
		t.Fatalf("NATS job result correlation = %+v", result)
	}
	if _, err := encodeAgentNATSJobResult(pending, deviceID, time.Time{}); err == nil {
		t.Fatal("zero emission time was accepted")
	}
	invalid := *pending
	invalid.Status = "started"
	if _, err := encodeAgentNATSJobResult(&invalid, deviceID, time.Now()); err == nil {
		t.Fatal("non-terminal NATS result status was accepted")
	}
	invalid = *pending
	invalid.Phase = "executing"
	if _, err := encodeAgentNATSJobResult(&invalid, deviceID, time.Now()); err == nil {
		t.Fatal("NATS result outside reporting phase was accepted")
	}

	ack := agentNATSJobResultAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobResultAckType,
		MessageID: pending.NATSResultMessageID,
		JobID: pending.ID,
		ClaimID: pending.ClaimID,
		DeviceID: deviceID,
		Accepted: true,
		HTTPStatus: http.StatusOK,
		Status: "recorded",
	}
	ackBytes, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err := decodeAgentNATSJobResultAck(ackBytes)
	if err != nil {
		t.Fatalf("decode valid result ack: %v", err)
	}
	if !decodedAck.Accepted || decodedAck.MessageID != pending.NATSResultMessageID {
		t.Fatalf("decoded result ack = %+v", decodedAck)
	}
	unknown := bytes.TrimSuffix(ackBytes, []byte("}"))
	unknown = append(unknown, []byte(`,"unexpected":true}`)...)
	if _, err := decodeAgentNATSJobResultAck(unknown); err == nil {
		t.Fatal("unknown result ack field was accepted")
	}
	ack.Accepted = false
	ack.HTTPStatus = http.StatusConflict
	ackBytes, _ = json.Marshal(ack)
	if decoded, err := decodeAgentNATSJobResultAck(ackBytes); err != nil || decoded.Accepted || decoded.HTTPStatus != http.StatusConflict {
		t.Fatalf("valid negative result ack = %+v, err=%v", decoded, err)
	}
	ack.Accepted = true
	ack.HTTPStatus = http.StatusConflict
	ackBytes, _ = json.Marshal(ack)
	if _, err := decodeAgentNATSJobResultAck(ackBytes); err == nil {
		t.Fatal("inconsistent accepted/status acknowledgement was accepted")
	}
}

func TestAgentNATSResultMessageIDPersistsBeforeHTTPSFallbackAndSurvivesRetry(t *testing.T) {
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "agent-result-fallback.db"), bytes.Repeat([]byte{0x71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "44444444-4444-4444-8444-444444444444",
		Action: "inventory.refresh",
		Phase: "reporting",
		Status: "succeeded",
		Result: map[string]any{"message": "done"},
	}
	deviceID := "33333333-3333-4333-8333-333333333333"
	requests := 0
	var firstMessageID string
	httpServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/devices/"+deviceID+"/jobs/"+pending.ID+"/result" {
			t.Errorf("unexpected HTTPS fallback request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer device-token" {
			t.Errorf("HTTPS fallback omitted device bearer authorization")
		}
		var persisted PendingJob
		found, err := journal.GetJSON("pending_job", &persisted)
		if err != nil || !found || persisted.NATSResultMessageID == "" {
			t.Errorf("stable NATS result message ID was not persisted before HTTP fallback: found=%t pending=%+v err=%v", found, persisted, err)
		}
		if requests == 1 {
			firstMessageID = persisted.NATSResultMessageID
		} else if persisted.NATSResultMessageID != firstMessageID {
			t.Errorf("result message ID changed across retries: first=%q current=%q", firstMessageID, persisted.NATSResultMessageID)
		}
		var body struct {
			ClaimID string `json:"claim_id"`
			Status string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode HTTP fallback body: %v", err)
		}
		if body.ClaimID != pending.ClaimID || body.Status != pending.Status {
			t.Errorf("HTTP fallback body = %+v", body)
		}
		if requests == 1 {
			http.Error(w, `{"error":"temporary_failure"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"recorded"}`))
	}))
	defer httpServer.Close()
	client := &Client{
		cfg: Config{ServerURL: httpServer.URL, DeviceID: deviceID, DeviceToken: "device-token", PendingJob: pending},
		http: httpServer.Client(),
		journal: journal,
	}
	if err := client.persistConfig(); err != nil {
		t.Fatal(err)
	}
	if err := client.reportPendingJob(context.Background()); err == nil {
		t.Fatal("first HTTPS fallback failure was ignored")
	}
	var afterFirst PendingJob
	found, err := journal.GetJSON("pending_job", &afterFirst)
	if err != nil || !found || afterFirst.NATSResultMessageID == "" {
		t.Fatalf("pending result was not retained after fallback failure: found=%t pending=%+v err=%v", found, afterFirst, err)
	}
	if err := client.reportPendingJob(context.Background()); err != nil {
		t.Fatalf("HTTPS fallback retry failed: %v", err)
	}
	if requests != 2 || firstMessageID == "" {
		t.Fatalf("HTTP fallback requests=%d first message ID=%q", requests, firstMessageID)
	}
	var cleared PendingJob
	if found, err := journal.GetJSON("pending_job", &cleared); err != nil || found {
		t.Fatalf("pending result journal was not cleared after successful fallback: found=%t err=%v", found, err)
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


func TestAgentNATSJobHeartbeatEnvelopeAndAckAreStrictlyCorrelated(t *testing.T) {
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "44444444-4444-4444-8444-444444444444",
		Phase: "executing",
	}
	const deviceID = "33333333-3333-4333-8333-333333333333"
	message, err := newAgentNATSJobHeartbeatMessage(pending, deviceID, 7)
	if err != nil {
		t.Fatalf("create valid heartbeat: %v", err)
	}
	payload, err := encodeAgentNATSJobHeartbeat(message)
	if err != nil {
		t.Fatalf("encode valid heartbeat: %v", err)
	}
	var decoded agentNATSJobHeartbeatMessage
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ProtocolVersion != agentNATSWorkMessageVersion ||
		decoded.Type != agentNATSJobHeartbeatType ||
		decoded.MessageID != message.MessageID ||
		decoded.JobID != pending.ID || decoded.ClaimID != pending.ClaimID ||
		decoded.DeviceID != deviceID || decoded.Sequence != 7 {
		t.Fatalf("heartbeat envelope = %+v, want %+v", decoded, message)
	}
	if _, err := encodeAgentNATSJobHeartbeat(agentNATSJobHeartbeatMessage{ProtocolVersion:1,Type:agentNATSJobHeartbeatType,MessageID:message.MessageID,JobID:message.JobID,ClaimID:message.ClaimID,DeviceID:deviceID}); err == nil {
		t.Fatal("zero heartbeat sequence was accepted")
	}
	invalid := *pending
	invalid.Phase = "reporting"
	if _, err := newAgentNATSJobHeartbeatMessage(&invalid, deviceID, 8); err == nil {
		t.Fatal("heartbeat outside active execution phase was accepted")
	}

	ack := agentNATSJobHeartbeatAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobHeartbeatAckType,
		MessageID: message.MessageID,
		JobID: message.JobID,
		ClaimID: message.ClaimID,
		DeviceID: deviceID,
		Sequence: message.Sequence,
		Accepted: true,
		HTTPStatus: http.StatusOK,
		Status: "heartbeat_recorded",
	}
	ackBytes, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	unknown := append([]byte(nil), ackBytes...)
	unknown = bytes.TrimSuffix(unknown, []byte("}"))
	unknown = append(unknown, []byte(",\"unexpected\":true}")...)
	if _, err := decodeAgentNATSJobHeartbeatAck(unknown); err == nil {
		t.Fatal("unknown field in heartbeat acknowledgement was accepted")
	}
	if _, err := decodeAgentNATSJobHeartbeatAck(append(append([]byte(nil), ackBytes...), []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON in heartbeat acknowledgement was accepted")
	}
	decodedAck, err := decodeAgentNATSJobHeartbeatAck(ackBytes)
	if err != nil {
		t.Fatalf("decode valid heartbeat acknowledgement: %v", err)
	}
	if !decodedAck.Accepted || decodedAck.Sequence != message.Sequence ||
		decodedAck.MessageID != message.MessageID || decodedAck.ClaimID != message.ClaimID {
		t.Fatalf("decoded heartbeat acknowledgement = %+v", decodedAck)
	}
	ack.Accepted = false
	ack.HTTPStatus = http.StatusConflict
	ackBytes, _ = json.Marshal(ack)
	if decoded, err := decodeAgentNATSJobHeartbeatAck(ackBytes); err != nil ||
		decoded.Accepted || decoded.HTTPStatus != http.StatusConflict {
		t.Fatalf("valid negative heartbeat acknowledgement = %+v, err=%v", decoded, err)
	}
	ack.Accepted = true
	if _, err := decodeAgentNATSJobHeartbeatAck(mustMarshalHeartbeatAck(t, ack)); err == nil {
		t.Fatal("inconsistent heartbeat acknowledgement was accepted")
	}
}

func mustMarshalHeartbeatAck(t *testing.T, ack agentNATSJobHeartbeatAck) []byte {
	t.Helper()
	payload, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}


func TestAgentPendingJobHeartbeatSequencePersistsInEncryptedJournal(t *testing.T) {
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "agent-heartbeat-sequence.db"), bytes.Repeat([]byte{0x62}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "44444444-4444-4444-8444-444444444444",
		Phase: "executing",
		HeartbeatSequence: 19,
	}
	if err := journal.PutJSON("pending_job", pending); err != nil {
		t.Fatal(err)
	}
	var recovered PendingJob
	found, err := journal.GetJSON("pending_job", &recovered)
	if err != nil || !found {
		t.Fatalf("recover pending job heartbeat sequence: found=%t err=%v", found, err)
	}
	if recovered.HeartbeatSequence != pending.HeartbeatSequence ||
		recovered.ClaimID != pending.ClaimID || recovered.ID != pending.ID {
		t.Fatalf("recovered pending job = %+v, want sequence %d", recovered, pending.HeartbeatSequence)
	}
}


func TestAgentNATSJobProgressEnvelopeAndAcknowledgementAreStrict(t *testing.T) {
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "44444444-4444-4444-8444-444444444444",
		Phase: "executing",
	}
	event := PendingJobProgress{
		MessageID: "11111111-1111-4111-8111-111111111111",
		Sequence: 1,
		Stage: "executing",
		Message: "The requested action is executing.",
	}
	const deviceID = "33333333-3333-4333-8333-333333333333"
	message, err := newAgentNATSJobProgressMessage(pending, event, deviceID)
	if err != nil {
		t.Fatalf("create progress message: %v", err)
	}
	payload, err := encodeAgentNATSJobProgress(message)
	if err != nil {
		t.Fatalf("encode progress message: %v", err)
	}
	var decoded agentNATSJobProgressMessage
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.MessageID != event.MessageID || decoded.JobID != pending.ID ||
		decoded.ClaimID != pending.ClaimID || decoded.DeviceID != deviceID ||
		decoded.Sequence != event.Sequence || decoded.Stage != event.Stage ||
		decoded.Message != event.Message {
		t.Fatalf("decoded progress = %+v, want %+v", decoded, message)
	}
	ack := agentNATSJobProgressAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobProgressAckType,
		MessageID: message.MessageID,
		JobID: message.JobID,
		ClaimID: message.ClaimID,
		DeviceID: message.DeviceID,
		Sequence: message.Sequence,
		Accepted: true,
		HTTPStatus: http.StatusOK,
		Status: "progress_recorded",
	}
	ackBytes, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err := decodeAgentNATSJobProgressAck(ackBytes)
	if err != nil {
		t.Fatalf("decode progress acknowledgement: %v", err)
	}
	if !decodedAck.Accepted || decodedAck.MessageID != message.MessageID ||
		decodedAck.JobID != message.JobID || decodedAck.ClaimID != message.ClaimID ||
		decodedAck.DeviceID != deviceID || decodedAck.Sequence != event.Sequence {
		t.Fatalf("decoded acknowledgement does not match progress event: %+v", decodedAck)
	}
	unknown := append([]byte(nil), ackBytes...)
	unknown = bytes.TrimSuffix(unknown, []byte("}"))
	unknown = append(unknown, []byte(`,\"unexpected\":true}`)...)
	if _, err := decodeAgentNATSJobProgressAck(unknown); err == nil {
		t.Fatal("unknown progress acknowledgement field was accepted")
	}
	if _, err := decodeAgentNATSJobProgressAck(append(append([]byte(nil), ackBytes...), []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON in progress acknowledgement was accepted")
	}
	invalid := *pending
	invalid.Phase = "reporting"
	if _, err := newAgentNATSJobProgressMessage(&invalid, event, deviceID); err != nil {
		t.Fatalf("reporting-phase progress must be deliverable before terminal result: %v", err)
	}
	event.Stage = "completed"
	if _, err := newAgentNATSJobProgressMessage(pending, event, deviceID); err == nil {
		t.Fatal("unsupported progress stage was accepted")
	}
}

func TestAgentPendingJobProgressQueuePersistsInEncryptedJournal(t *testing.T) {
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "agent-progress.db"), bytes.Repeat([]byte{0x73}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "44444444-4444-4444-8444-444444444444",
		Phase: "reporting",
		ProgressSequence: 2,
		PendingProgress: []PendingJobProgress{
			{MessageID:"11111111-1111-4111-8111-111111111111",Sequence:1,Stage:"preparing",Message:"The Agent accepted the job and is preparing execution."},
			{MessageID:"55555555-5555-4555-8555-555555555555",Sequence:2,Stage:"executing",Message:"The requested action is executing."},
		},
	}
	if err := journal.PutJSON("pending_job", pending); err != nil {
		t.Fatal(err)
	}
	var recovered PendingJob
	found, err := journal.GetJSON("pending_job", &recovered)
	if err != nil || !found {
		t.Fatalf("recover pending job progress: found=%t err=%v", found, err)
	}
	if recovered.ID != pending.ID || recovered.ClaimID != pending.ClaimID ||
		recovered.ProgressSequence != pending.ProgressSequence ||
		len(recovered.PendingProgress) != len(pending.PendingProgress) {
		t.Fatalf("recovered progress journal = %+v, want %+v", recovered, pending)
	}
	for i, event := range pending.PendingProgress {
		if recovered.PendingProgress[i] != event {
			t.Fatalf("recovered event %d = %+v, want %+v", i, recovered.PendingProgress[i], event)
		}
	}
}


func TestAgentJobProgressHTTPFallbackRetainsAndReplaysUnacknowledgedEvent(t *testing.T) {
	const deviceID = "33333333-3333-4333-8333-333333333333"
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "44444444-4444-4444-8444-444444444444",
		Phase: "executing",
	}
	reject := true
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost ||
			r.URL.Path != "/api/v1/devices/"+deviceID+"/jobs/"+pending.ID+"/progress" ||
			r.Header.Get("Authorization") != "Bearer device-token" {
			http.Error(w, "unexpected progress request", http.StatusBadRequest)
			return
		}
		var message agentNATSJobProgressMessage
		if err := json.NewDecoder(r.Body).Decode(&message); err != nil {
			http.Error(w, "invalid progress body", http.StatusBadRequest)
			return
		}
		if message.JobID != pending.ID || message.ClaimID != pending.ClaimID ||
			message.DeviceID != deviceID || message.Sequence != 1 {
			http.Error(w, "progress identity mismatch", http.StatusBadRequest)
			return
		}
		if reject {
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status":"progress_recorded","sequence":message.Sequence})
	}))
	defer server.Close()
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "progress-fallback.db"), bytes.Repeat([]byte{0x45}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	client := &Client{
		cfg: Config{ServerURL:server.URL,DeviceID:deviceID,DeviceToken:"device-token",PendingJob:pending},
		http: server.Client(),
		journal: journal,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.reportJobProgress(ctx, pending, "preparing", "The Agent accepted the job and is preparing execution."); err == nil {
		t.Fatal("unavailable HTTPS fallback unexpectedly acknowledged progress")
	}
	if len(pending.PendingProgress) != 1 || pending.ProgressSequence != 1 {
		t.Fatalf("progress event was not retained after failed fallback: %+v", pending)
	}
	var recovered PendingJob
	found, err := journal.GetJSON("pending_job", &recovered)
	if err != nil || !found || len(recovered.PendingProgress) != 1 ||
		recovered.PendingProgress[0].MessageID != pending.PendingProgress[0].MessageID {
		t.Fatalf("encrypted progress queue was not durable: found=%t recovered=%+v err=%v", found, recovered, err)
	}
	reject = false
	if err := client.flushPendingJobProgress(ctx, pending); err != nil {
		t.Fatalf("replay pending progress through HTTPS fallback: %v", err)
	}
	if len(pending.PendingProgress) != 0 || requests != 2 {
		t.Fatalf("progress queue was not retired after acknowledgement: queue=%+v requests=%d", pending.PendingProgress, requests)
	}
	recovered = PendingJob{}
	if found, err := journal.GetJSON("pending_job", &recovered); err != nil || !found || len(recovered.PendingProgress) != 0 {
		t.Fatalf("acknowledged progress was not retired from journal: found=%t recovered=%+v err=%v", found, recovered, err)
	}
}


func TestAgentRestartReplaysProgressBeforeTerminalResultAndRetiresJournal(t *testing.T) {
	const deviceID = "33333333-3333-4333-8333-333333333333"
	const jobID = "22222222-2222-4222-8222-222222222222"
	const claimID = "44444444-4444-4444-8444-444444444444"
	const progressMessageID = "11111111-1111-4111-8111-111111111111"
	const resultMessageID = "55555555-5555-4555-8555-555555555555"
	journalPath := filepath.Join(t.TempDir(), "agent-restart-recovery.db")
	journalKey := bytes.Repeat([]byte{0x39}, 32)
	journal, err := agentstate.Open(journalPath, journalKey)
	if err != nil {
		t.Fatal(err)
	}
	pending := &PendingJob{
		ID: jobID,
		ClaimID: claimID,
		Action: "inventory.refresh",
		Attempt: 1,
		Phase: "reporting",
		Status: "succeeded",
		Result: map[string]any{"message":"Inventory refreshed"},
		NATSResultMessageID: resultMessageID,
		ProgressSequence: 1,
		PendingProgress: []PendingJobProgress{
			{MessageID:progressMessageID,Sequence:1,Stage:"reporting",Message:"Execution returned an outcome; preparing the result report."},
		},
	}
	if err := journal.PutJSON("pending_job", pending); err != nil {
		journal.Close()
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	var requestOrder []string
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer device-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/progress":
			if r.Method != http.MethodPost {
				t.Errorf("progress method=%s, want POST", r.Method)
			}
			var progress agentNATSJobProgressMessage
			if err := json.NewDecoder(r.Body).Decode(&progress); err != nil {
				t.Errorf("decode replayed progress: %v", err)
				http.Error(w, "invalid progress", http.StatusBadRequest)
				return
			}
			if progress.MessageID != progressMessageID || progress.JobID != jobID ||
				progress.ClaimID != claimID || progress.DeviceID != deviceID || progress.Sequence != 1 {
				t.Errorf("replayed progress identity changed: %+v", progress)
			}
			requestOrder = append(requestOrder, "progress")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status":"progress_recorded","sequence":progress.Sequence})
		case "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/result":
			if r.Method != http.MethodPost {
				t.Errorf("result method=%s, want POST", r.Method)
			}
			var result map[string]any
			if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
				t.Errorf("decode replayed terminal result: %v", err)
				http.Error(w, "invalid result", http.StatusBadRequest)
				return
			}
			if result["claim_id"] != claimID || result["status"] != "succeeded" {
				t.Errorf("terminal result identity/outcome changed: %#v", result)
			}
			requestOrder = append(requestOrder, "result")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"already_recorded"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer httpServer.Close()

	// Reopen the encrypted journal to simulate an Agent process restart.
	restartedJournal, err := agentstate.Open(journalPath, journalKey)
	if err != nil {
		t.Fatal(err)
	}
	defer restartedJournal.Close()
	var recovered PendingJob
	found, err := restartedJournal.GetJSON("pending_job", &recovered)
	if err != nil || !found {
		t.Fatalf("recover pending job after restart: found=%t err=%v", found, err)
	}
	client := &Client{
		cfg: Config{ServerURL:httpServer.URL,DeviceID:deviceID,DeviceToken:"device-token",PendingJob:&recovered},
		http: httpServer.Client(),
		journal: restartedJournal,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.resumePendingJob(ctx); err != nil {
		t.Fatalf("resume pending job after restart: %v", err)
	}
	if len(requestOrder) != 2 || requestOrder[0] != "progress" || requestOrder[1] != "result" {
		t.Fatalf("recovery request order=%v; want [progress result]", requestOrder)
	}
	if client.cfg.PendingJob != nil {
		t.Fatalf("pending job remained after acknowledged recovery: %+v", client.cfg.PendingJob)
	}
	var cleared PendingJob
	found, err = restartedJournal.GetJSON("pending_job", &cleared)
	if err != nil || found {
		t.Fatalf("encrypted pending-job journal remained after recovery: found=%t err=%v", found, err)
	}
}


func TestAgentRestartDuringExecutionReportsUnknownOutcomeWithoutReplay(t *testing.T) {
	const deviceID = "33333333-3333-4333-8333-333333333333"
	const jobID = "22222222-2222-4222-8222-222222222222"
	const claimID = "44444444-4444-4444-8444-444444444444"
	const progressMessageID = "11111111-1111-4111-8111-111111111111"
	journalPath := filepath.Join(t.TempDir(), "agent-execution-restart.db")
	journalKey := bytes.Repeat([]byte{0x4a}, 32)
	journal, err := agentstate.Open(journalPath, journalKey)
	if err != nil {
		t.Fatal(err)
	}
	pending := &PendingJob{
		ID: jobID,
		ClaimID: claimID,
		Action: "inventory.refresh",
		Attempt: 1,
		Phase: "executing",
		HeartbeatSequence: 4,
		ProgressSequence: 1,
		PendingProgress: []PendingJobProgress{
			{MessageID:progressMessageID,Sequence:1,Stage:"executing",Message:"The requested action is executing."},
		},
	}
	if err := journal.PutJSON("pending_job", pending); err != nil {
		journal.Close()
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	var order []string
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer device-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/progress":
			var progress agentNATSJobProgressMessage
			if err := json.NewDecoder(r.Body).Decode(&progress); err != nil {
				t.Errorf("decode interrupted progress: %v", err)
				http.Error(w, "invalid progress", http.StatusBadRequest)
				return
			}
			if progress.MessageID!=progressMessageID||progress.ClaimID!=claimID||progress.Sequence!=1 {
				t.Errorf("interrupted progress identity changed: %+v",progress)
			}
			order=append(order,"progress")
			w.Header().Set("Content-Type","application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status":"progress_recorded","sequence":progress.Sequence})
		case "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/result":
			var result struct{
				ClaimID string `json:"claim_id"`
				Status string `json:"status"`
				Error string `json:"error"`
				Result map[string]any `json:"result"`
			}
			if err:=json.NewDecoder(r.Body).Decode(&result);err!=nil{
				t.Errorf("decode interrupted terminal result: %v",err)
				http.Error(w,"invalid result",http.StatusBadRequest)
				return
			}
			if result.ClaimID!=claimID||result.Status!="failed"||result.Error!="agent_interrupted_outcome_unknown"||
				!strings.Contains(fmt.Sprint(result.Result["message"]),"not automatically repeated"){
				t.Errorf("restart did not report uncertain, non-replayed outcome: %+v",result)
			}
			order=append(order,"result")
			w.Header().Set("Content-Type","application/json")
			_,_=w.Write([]byte(`{"status":"recorded"}`))
		default:
			// Any polling or action-specific call would be a replay and is a test failure.
			t.Errorf("unexpected request during interrupted execution recovery: %s %s",r.Method,r.URL.Path)
			http.NotFound(w,r)
		}
	}))
	defer httpServer.Close()

	restartedJournal,err:=agentstate.Open(journalPath,journalKey)
	if err!=nil{t.Fatal(err)}
	defer restartedJournal.Close()
	var recovered PendingJob
	found,err:=restartedJournal.GetJSON("pending_job",&recovered)
	if err!=nil||!found{t.Fatalf("recover executing job: found=%t err=%v",found,err)}
	if recovered.Phase!="executing"||recovered.HeartbeatSequence!=4||recovered.ProgressSequence!=1{
		t.Fatalf("recovered execution journal lost state: %+v",recovered)
	}
	client:=&Client{
		cfg:Config{ServerURL:httpServer.URL,DeviceID:deviceID,DeviceToken:"device-token",PendingJob:&recovered},
		http:httpServer.Client(),
		journal:restartedJournal,
	}
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
	defer cancel()
	if err:=client.resumePendingJob(ctx);err!=nil{
		t.Fatalf("reconcile interrupted execution after restart: %v",err)
	}
	if len(order)!=2||order[0]!="progress"||order[1]!="result"{
		t.Fatalf("interrupted execution recovery order=%v; want [progress result]",order)
	}
	if client.cfg.PendingJob!=nil{
		t.Fatalf("completed uncertain-outcome report left a pending job: %+v",client.cfg.PendingJob)
	}
	var remaining PendingJob
	if found,err:=restartedJournal.GetJSON("pending_job",&remaining);err!=nil||found{
		t.Fatalf("interrupted executing journal not retired after acknowledged result: found=%t err=%v",found,err)
	}
}


func TestAgentNATSForceCancelEnvelopeReceiptAndEncryptedDeduplication(t *testing.T) {
	message:=agentNATSJobCancelMessage{
		ProtocolVersion:agentNATSWorkMessageVersion,Type:agentNATSJobCancelType,
		MessageID:"11111111-1111-4111-8111-111111111111",
		RequestID:"22222222-2222-4222-8222-222222222222",
		JobID:"33333333-3333-4333-8333-333333333333",
		DeviceID:"44444444-4444-4444-8444-444444444444",
		ClaimID:"55555555-5555-4555-8555-555555555555",
		Reason:"Operator requested Force cancel.",
		CreatedAt:time.Date(2026,12,8,12,0,0,0,time.UTC),
	}
	payload,err:=json.Marshal(message)
	if err!=nil{t.Fatal(err)}
	decoded,err:=decodeAgentNATSJobCancelMessage(payload)
	if err!=nil{t.Fatalf("decode valid Force cancel: %v",err)}
	if decoded!=message{t.Fatalf("decoded Force cancel=%+v, want %+v",decoded,message)}
	unknown:=bytes.TrimSuffix(append([]byte(nil),payload...),[]byte("}"))
	unknown=append(unknown,[]byte(`,\"unexpected\":true}`)...)
	if _,err:=decodeAgentNATSJobCancelMessage(unknown);err==nil{t.Fatal("unknown Force cancel field was accepted")}
	invalid:=message
	invalid.Reason="first line\nsecond line"
	invalidBytes,_:=json.Marshal(invalid)
	if _,err:=decodeAgentNATSJobCancelMessage(invalidBytes);err==nil{t.Fatal("multiline Force cancel reason was accepted")}
	invalid=message
	invalid.ClaimID="not-a-claim"
	invalidBytes,_=json.Marshal(invalid)
	if _,err:=decodeAgentNATSJobCancelMessage(invalidBytes);err==nil{t.Fatal("invalid Force cancel claim was accepted")}

	receiptBytes,err:=encodeAgentNATSJobCancelReceipt(message,time.Now().UTC())
	if err!=nil{t.Fatalf("encode Force cancel receipt: %v",err)}
	var receipt agentNATSJobCancelReceipt
	if err:=json.Unmarshal(receiptBytes,&receipt);err!=nil{t.Fatal(err)}
	if receipt.Type!=agentNATSJobCancelReceiptType||receipt.MessageID!=message.MessageID||
		receipt.RequestID!=message.RequestID||receipt.JobID!=message.JobID||
		receipt.DeviceID!=message.DeviceID||receipt.ClaimID!=message.ClaimID {
		t.Fatalf("Force cancel receipt identity mismatch: %+v",receipt)
	}

	journal,err:=agentstate.Open(filepath.Join(t.TempDir(),"force-cancel-inbox.db"),bytes.Repeat([]byte{0x5a},32))
	if err!=nil{t.Fatal(err)}
	defer journal.Close()
	key:=agentNATSJobCancelJournalPrefix+message.RequestID
	first,err:=journal.PutJSONIfAbsent(key,message)
	if err!=nil{t.Fatal(err)}
	message.Reason="changed duplicate"
	second,err:=journal.PutJSONIfAbsent(key,message)
	if err!=nil{t.Fatal(err)}
	if first==second{t.Fatal("Force cancel journal failed to report duplicate stable request ID")}
	var stored agentNATSJobCancelMessage
	found,err:=journal.GetJSON(key,&stored)
	if err!=nil||!found{t.Fatalf("read encrypted Force cancel journal: found=%t err=%v",found,err)}
	if stored.Reason!="Operator requested Force cancel."||stored.ClaimID!="55555555-5555-4555-8555-555555555555"{
		t.Fatalf("duplicate Force cancel overwrote the first encrypted request: %+v",stored)
	}
}

func TestAgentActiveJobForceCancelOnlyCancelsMatchingClaim(t *testing.T) {
	client:=&Client{}
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	if err:=client.registerActiveJob("33333333-3333-4333-8333-333333333333","55555555-5555-4555-8555-555555555555",cancel);err!=nil{
		t.Fatal(err)
	}
	client.cancelActiveJob("33333333-3333-4333-8333-333333333333","66666666-6666-4666-8666-666666666666")
	select{
	case <-ctx.Done():t.Fatal("Force cancel for another claim cancelled active execution")
	default:
	}
	client.cancelActiveJob("33333333-3333-4333-8333-333333333333","55555555-5555-4555-8555-555555555555")
	select{
	case <-ctx.Done():
	case <-time.After(time.Second):t.Fatal("matching Force cancel did not interrupt active job context")
	}
	client.unregisterActiveJob("33333333-3333-4333-8333-333333333333","55555555-5555-4555-8555-555555555555")
}

func TestAgentForceCancelBeforeStartReportsTerminalAndNotStartedOutcome(t *testing.T) {
	const deviceID="44444444-4444-4444-8444-444444444444"
	const jobID="33333333-3333-4333-8333-333333333333"
	const claimID="55555555-5555-4555-8555-555555555555"
	const requestID="22222222-2222-4222-8222-222222222222"
	const messageID="11111111-1111-4111-8111-111111111111"
	journal,err:=agentstate.Open(filepath.Join(t.TempDir(),"force-cancel-before-start.db"),bytes.Repeat([]byte{0x6a},32))
	if err!=nil{t.Fatal(err)}
	defer journal.Close()
	pending:=&PendingJob{ID:jobID,ClaimID:claimID,Action:"patch.install",Attempt:1,Phase:"received"}
	if err:=journal.PutJSON("pending_job",pending);err!=nil{t.Fatal(err)}
	var order []string
	var resultBody map[string]any
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.Header.Get("Authorization")!="Bearer device-token"{http.Error(w,"unauthorized",http.StatusUnauthorized);return}
		switch r.URL.Path{
		case "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/claims/"+claimID:
			if r.Method!=http.MethodGet{t.Errorf("claim resolution method=%s",r.Method)}
			order=append(order,"resolve")
			w.Header().Set("Content-Type","application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"journal_action":"force_cancel","cancel_request_id":requestID,"cancel_reason":"Operator requested Force cancel.",
				"job_id":jobID,"device_id":deviceID,"claim_id":claimID,
			})
		case "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/result":
			if r.Method!=http.MethodPost{t.Errorf("result method=%s",r.Method)}
			if err:=json.NewDecoder(r.Body).Decode(&resultBody);err!=nil{t.Errorf("decode terminal result: %v",err)}
			order=append(order,"result")
			w.Header().Set("Content-Type","application/json")
			_,_=w.Write([]byte(`{"status":"recorded"}`))
		case "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/cancellations/"+requestID+"/outcome":
			var body map[string]any
			if err:=json.NewDecoder(r.Body).Decode(&body);err!=nil{t.Errorf("decode cancel outcome: %v",err)}
			if body["claim_id"]!=claimID||body["outcome"]!="not_started"{
				t.Errorf("Force cancel before-start outcome body=%#v",body)
			}
			order=append(order,"outcome")
			w.Header().Set("Content-Type","application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status":"recorded","outcome":"not_started"})
		default:
			t.Errorf("unexpected request during Force cancel before start: %s %s",r.Method,r.URL.Path)
			http.NotFound(w,r)
		}
	}))
	defer server.Close()
	client:=&Client{
		cfg:Config{ServerURL:server.URL,DeviceID:deviceID,DeviceToken:"device-token",PendingJob:pending},
		http:server.Client(),journal:journal,
	}
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
	defer cancel()
	requested,err:=client.forceCancelForClaim(ctx,pending)
	if err!=nil||!requested{t.Fatalf("reconcile Force cancel before start: requested=%t err=%v",requested,err)}
	if err:=client.finishForceCancelBeforeStart(ctx,pending,"Force cancel was requested before this Agent started the action.");err!=nil{
		t.Fatalf("finish Force cancel before start: %v",err)
	}
	if len(order)!=3||order[0]!="resolve"||order[1]!="result"||order[2]!="outcome"{
		t.Fatalf("Force cancel request order=%v; want [resolve result outcome]",order)
	}
	if resultBody["claim_id"]!=claimID||resultBody["status"]!="cancelled"{
		t.Fatalf("Force cancel terminal job result=%#v",resultBody)
	}
	if client.cfg.PendingJob!=nil{t.Fatalf("pending job remains after confirmed not_started report: %+v",client.cfg.PendingJob)}
	var leftover PendingJob
	if found,err:=journal.GetJSON("pending_job",&leftover);err!=nil||found{
		t.Fatalf("pending job journal not cleared after Force cancel: found=%t err=%v",found,err)
	}
	var cancelRecord agentNATSJobCancelMessage
	if found,err:=journal.GetJSON(agentNATSJobCancelJournalPrefix+requestID,&cancelRecord);err!=nil||found{
		t.Fatalf("Force cancel journal was not retired after outcome ACK: found=%t err=%v",found,err)
	}
}
