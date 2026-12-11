package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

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
	indeterminate := *pending
	indeterminate.Status = "indeterminate"
	indeterminate.Error = "agent_interrupted_outcome_unknown"
	indeterminatePayload, err := encodeAgentNATSJobResult(&indeterminate, deviceID, time.Now().UTC())
	if err != nil {
		t.Fatalf("encode indeterminate NATS result: %v", err)
	}
	var indeterminateMessage agentNATSJobResultMessage
	if err := json.Unmarshal(indeterminatePayload, &indeterminateMessage); err != nil {
		t.Fatal(err)
	}
	if indeterminateMessage.Status != "indeterminate" || indeterminateMessage.Error != "agent_interrupted_outcome_unknown" {
		t.Fatalf("NATS envelope changed indeterminate result: %+v", indeterminateMessage)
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

func TestDecodeAgentNATSWorkReceiptAckRequiresCorrelatedAcceptedReceipt(t *testing.T) {
	ack := agentNATSWorkReceiptAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSWorkReceiptAckType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		JobID: "22222222-2222-4222-8222-222222222222",
		DeviceID: "33333333-3333-4333-8333-333333333333",
		Accepted: true,
		Status: "acknowledged",
	}
	payload, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAgentNATSWorkReceiptAck(payload)
	if err != nil || decoded != ack {
		t.Fatalf("decode valid receipt ACK = %+v err=%v", decoded, err)
	}
	ack.Status = "already_acknowledged"
	payload, _ = json.Marshal(ack)
	if _, err := decodeAgentNATSWorkReceiptAck(payload); err != nil {
		t.Fatalf("idempotent duplicate receipt ACK was rejected: %v", err)
	}
	for name, mutate := range map[string]func(*agentNATSWorkReceiptAck){
		"negative": func(a *agentNATSWorkReceiptAck) { a.Accepted = false },
		"wrong type": func(a *agentNATSWorkReceiptAck) { a.Type = "job_result_ack" },
		"invalid message id": func(a *agentNATSWorkReceiptAck) { a.MessageID = "not-a-uuid" },
		"unsupported status": func(a *agentNATSWorkReceiptAck) { a.Status = "accepted" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := ack
			mutate(&invalid)
			encoded, err := json.Marshal(invalid)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeAgentNATSWorkReceiptAck(encoded); err == nil {
				t.Fatal("invalid NATS work receipt acknowledgement was accepted")
			}
		})
	}
	unknown := bytes.TrimSuffix(payload, []byte("}"))
	unknown = append(unknown, []byte(`,"unexpected":true}`)...)
	if _, err := decodeAgentNATSWorkReceiptAck(unknown); err == nil {
		t.Fatal("unknown receipt acknowledgement field was accepted")
	}
	if _, err := decodeAgentNATSWorkReceiptAck(append(append([]byte(nil), payload...), []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON in receipt acknowledgement was accepted")
	}
}

func TestAgentNATSInboxCycleCleanupRetainsWorkUntilServerACK(t *testing.T) {
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "nats-inbox-cleanup.db"), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	client := &Client{journal: journal}
	work := agentNATSWorkAvailableMessage{
		ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSWorkAvailableType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		JobID: "22222222-2222-4222-8222-222222222222",
		DeviceID: "33333333-3333-4333-8333-333333333333",
		CreatedAt: time.Now().UTC(),
	}
	policy := agentNATSPolicySyncWakeMessage{
		ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSPolicySyncWakeType,
		MessageID: "44444444-4444-4444-8444-444444444444",
		AssignmentID: "55555555-5555-4555-8555-555555555555",
		DeviceID: work.DeviceID, Change: "assigned", CreatedAt: time.Now().UTC(),
	}
	workKey := agentNATSInboxKeyPrefix + work.MessageID
	policyKey := agentNATSInboxKeyPrefix + policy.MessageID
	if _, err := journal.PutJSONIfAbsent(workKey, work); err != nil {
		t.Fatal(err)
	}
	if _, err := journal.PutJSONIfAbsent(policyKey, policy); err != nil {
		t.Fatal(err)
	}
	snapshot, err := client.natsInboxSnapshot()
	if err != nil || len(snapshot) != 2 {
		t.Fatalf("snapshot encrypted inbox = %v err=%v", snapshot, err)
	}
	if err := client.clearNATSPolicyWakeInboxSnapshot(snapshot); err != nil {
		t.Fatal(err)
	}
	var recoveredWork agentNATSWorkAvailableMessage
	foundWork, err := journal.GetJSON(workKey, &recoveredWork)
	if err != nil || !foundWork || recoveredWork != work {
		t.Fatalf("unacknowledged work inbox entry was cleared: found=%t value=%+v err=%v", foundWork, recoveredWork, err)
	}
	var recoveredPolicy agentNATSPolicySyncWakeMessage
	foundPolicy, err := journal.GetJSON(policyKey, &recoveredPolicy)
	if err != nil || foundPolicy {
		t.Fatalf("processed Policy wake entry was not cleared: found=%t err=%v", foundPolicy, err)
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
			if result.ClaimID!=claimID||result.Status!="indeterminate"||result.Error!="agent_interrupted_outcome_unknown"||
				!strings.Contains(fmt.Sprint(result.Result["message"]),"indeterminate")||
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


func TestAgentForceCancelEnvelopeStrictIdentityAndOutcome(t *testing.T) {
	control:=agentNATSJobForceCancelMessage{
		ProtocolVersion:agentNATSWorkMessageVersion,Type:agentNATSJobForceCancelType,
		MessageID:"11111111-1111-4111-8111-111111111111",
		RequestID:"22222222-2222-4222-8222-222222222222",
		JobID:"33333333-3333-4333-8333-333333333333",
		ClaimID:"44444444-4444-4444-8444-444444444444",
		DeviceID:"55555555-5555-4555-8555-555555555555",
		Reason:"Approved operator cancellation",RequestedAt:time.Now().UTC(),
	}
	payload,err:=encodeAgentNATSJobForceCancelMessage(control);if err!=nil{t.Fatal(err)}
	decoded,err:=decodeAgentNATSJobForceCancelMessage(payload);if err!=nil{t.Fatal(err)}
	if decoded!=control{t.Fatalf("decoded Force cancel=%+v want %+v",decoded,control)}
	unknown:=strings.TrimSuffix(string(payload),"}")+",\"unexpected\":true}"
	if _,err:=decodeAgentNATSJobForceCancelMessage([]byte(unknown));err==nil{t.Fatal("unknown Force cancel field was accepted")}
	if _,err:=decodeAgentNATSJobForceCancelMessage(append(append([]byte(nil),payload...),[]byte("{}")...));err==nil{t.Fatal("trailing JSON was accepted")}
	invalid:=control;invalid.DeviceID="another-device"
	if _,err:=encodeAgentNATSJobForceCancelMessage(invalid);err==nil{t.Fatal("non-UUID device identity was accepted")}
	result:=agentNATSJobForceCancelResultMessage{
		ProtocolVersion:agentNATSWorkMessageVersion,Type:agentNATSJobForceCancelResultType,
		MessageID:control.MessageID,RequestID:control.RequestID,JobID:control.JobID,
		ClaimID:control.ClaimID,DeviceID:control.DeviceID,Outcome:"stopped",
		Detail:"Managed process tree terminated",ReportedAt:time.Now().UTC(),
	}
	if _,err:=encodeAgentNATSJobForceCancelResult(result);err!=nil{t.Fatalf("encode Force cancel result: %v",err)}
	result.Outcome="requested"
	if _,err:=encodeAgentNATSJobForceCancelResult(result);err==nil{t.Fatal("unsupported Force cancel outcome was accepted")}
}

func TestAgentForceCancelPersistsEncryptedTombstoneBeforeExecutionSignal(t *testing.T) {
	const deviceID="55555555-5555-4555-8555-555555555555"
	journal,err:=agentstate.Open(filepath.Join(t.TempDir(),"force-cancel-tombstone.db"),bytes.Repeat([]byte{0x6d},32))
	if err!=nil{t.Fatal(err)}
	defer journal.Close()
	client:=&Client{cfg:Config{DeviceID:deviceID},journal:journal,natsWorkWake:make(chan struct{},1)}
	control:=agentNATSJobForceCancelMessage{
		ProtocolVersion:agentNATSWorkMessageVersion,Type:agentNATSJobForceCancelType,
		MessageID:"11111111-1111-4111-8111-111111111111",
		RequestID:"22222222-2222-4222-8222-222222222222",
		JobID:"33333333-3333-4333-8333-333333333333",
		ClaimID:"44444444-4444-4444-8444-444444444444",
		DeviceID:deviceID,Reason:"Admin force cancel",RequestedAt:time.Now().UTC(),
	}
	payload,err:=encodeAgentNATSJobForceCancelMessage(control);if err!=nil{t.Fatal(err)}
	message:=&nats.Msg{Subject:"euryphos.v1.devices."+deviceID+".control",Data:payload}
	if err:=client.receiveNATSJobForceCancel(&nats.Conn{},message);err!=nil{t.Fatal(err)}
	var recovered agentNATSJobForceCancelMessage
	found,err:=journal.GetJSON(agentNATSForceCancelKeyPrefix+control.RequestID,&recovered)
	if err!=nil||!found{t.Fatalf("Force cancel tombstone not durably stored: found=%t err=%v",found,err)}
	if recovered!=control{t.Fatalf("recovered Force cancel=%+v want %+v",recovered,control)}
	select{case <-client.natsWorkWake:default:t.Fatal("Force cancel receipt did not wake reconciliation loop")}
	if err:=client.receiveNATSJobForceCancel(&nats.Conn{},message);err!=nil{t.Fatal(err)}
	recovered=agentNATSJobForceCancelMessage{}
	found,err=journal.GetJSON(agentNATSForceCancelKeyPrefix+control.RequestID,&recovered)
	if err!=nil||!found||recovered.MessageID!=control.MessageID{t.Fatalf("duplicate delivery replaced or lost tombstone: found=%t value=%+v err=%v",found,recovered,err)}
}


func TestAgentForceCancelReconnectReplaysLocalTombstoneAndNeverUsesHTTPS(t *testing.T) {
	const deviceID = "55555555-5555-4555-8555-555555555555"
	control := agentNATSJobForceCancelMessage{
		ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSJobForceCancelType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		RequestID: "22222222-2222-4222-8222-222222222222",
		JobID: "33333333-3333-4333-8333-333333333333",
		DeviceID: deviceID, Reason: "Prevent an unclaimed instruction from starting",
		RequestedAt: time.Now().UTC(),
	}
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "force-cancel-local-recovery.db"), bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if _, err := journal.PutJSONIfAbsent(agentNATSForceCancelKeyPrefix+control.RequestID, control); err != nil {
		t.Fatal(err)
	}
	httpRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpRequests++
		http.Error(w, "Agent Force Cancel must not use HTTPS", http.StatusForbidden)
	}))
	defer server.Close()
	client := &Client{
		cfg: Config{ServerURL: server.URL, DeviceID: deviceID, DeviceToken: "force-token"},
		http: server.Client(), journal: journal,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = client.reconcileForceCancellations(ctx)
	if err == nil || !strings.Contains(err.Error(), "NATS session is unavailable") {
		t.Fatalf("offline local Force Cancel recovery = %v; want a retryable NATS-unavailable error", err)
	}
	if httpRequests != 0 {
		t.Fatalf("Force Cancel recovery issued %d HTTPS requests while NATS was unavailable", httpRequests)
	}
	var recovered agentNATSJobForceCancelMessage
	found, err := journal.GetJSON(agentNATSForceCancelKeyPrefix+control.RequestID, &recovered)
	if err != nil || !found || recovered != control {
		t.Fatalf("unacknowledged Force Cancel tombstone was not retained: found=%t recovered=%+v err=%v", found, recovered, err)
	}
}

func TestAgentForceCancelTargetsOnlyMatchingActiveClaim(t *testing.T) {
	client:=&Client{}
	pending:=&PendingJob{ID:"33333333-3333-4333-8333-333333333333",ClaimID:"44444444-4444-4444-8444-444444444444"}
	ctx,cancel:=context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)
	client.registerActiveJob(pending,cancel)
	control:=agentNATSJobForceCancelMessage{
		JobID:pending.ID,ClaimID:pending.ClaimID,
	}
	if !client.cancelActiveJobForControl(control){t.Fatal("matching active claim was not cancelled")}
	if !errors.Is(context.Cause(ctx),errAgentForceCancelRequested){t.Fatalf("active execution cause=%v",context.Cause(ctx))}
	client.clearActiveJob(pending)
	ctx2,cancel2:=context.WithCancelCause(context.Background())
	defer cancel2(context.Canceled)
	pending2:=&PendingJob{ID:pending.ID,ClaimID:"55555555-5555-4555-8555-555555555555"}
	client.registerActiveJob(pending2,cancel2)
	if client.cancelActiveJobForControl(control){t.Fatal("stale claim cancelled a different active execution")}
	if context.Cause(ctx2)!=nil{t.Fatalf("unrelated active execution was cancelled: %v",context.Cause(ctx2))}
	client.clearActiveJob(pending2)
}


func TestAgentForceCancelDuringStartingPhasePreventsExecutionAndWaitsForNATSOutcomeAck(t *testing.T) {
	const deviceID = "55555555-5555-4555-8555-555555555555"
	const jobID = "33333333-3333-4333-8333-333333333333"
	const claimID = "44444444-4444-4444-8444-444444444444"
	const requestID = "22222222-2222-4222-8222-222222222222"
	const messageID = "11111111-1111-4111-8111-111111111111"
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "force-cancel-starting.db"), bytes.Repeat([]byte{0x19}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	pending := &PendingJob{ID: jobID, ClaimID: claimID, Action: "patch.install", Attempt: 1, Phase: "starting"}
	if err := journal.PutJSON("pending_job", pending); err != nil {
		t.Fatal(err)
	}
	control := agentNATSJobForceCancelMessage{
		ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSJobForceCancelType,
		MessageID: messageID, RequestID: requestID, JobID: jobID, ClaimID: claimID,
		DeviceID: deviceID, Reason: "Prevent pending instruction", RequestedAt: time.Now().UTC(),
	}
	if _, err := journal.PutJSONIfAbsent(agentNATSForceCancelKeyPrefix+requestID, control); err != nil {
		t.Fatal(err)
	}
	var jobResult struct {
		ClaimID string `json:"claim_id"`
		Status string `json:"status"`
		Error string `json:"error"`
	}
	jobResultRequests, forceCancelHTTPSRequests := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer force-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/result" {
			jobResultRequests++
			if err := json.NewDecoder(r.Body).Decode(&jobResult); err != nil {
				http.Error(w, "invalid job result", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"recorded"}`))
			return
		}
		if strings.Contains(r.URL.Path, "force-cancel") {
			forceCancelHTTPSRequests++
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	client := &Client{cfg: Config{ServerURL: server.URL, DeviceID: deviceID, DeviceToken: "force-token", PendingJob: pending}, http: server.Client(), journal: journal}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.processForceCancel(ctx, control); err == nil || !strings.Contains(err.Error(), "NATS session is unavailable") {
		t.Fatalf("starting-phase Force Cancel = %v; want NATS retry requirement", err)
	}
	if jobResult.Status != "cancelled" || jobResult.ClaimID != claimID || jobResult.Error != "force_cancelled" {
		t.Fatalf("starting-phase job outcome = %+v", jobResult)
	}
	if jobResultRequests != 1 || forceCancelHTTPSRequests != 0 {
		t.Fatalf("job-result HTTPS requests=%d Force Cancel HTTPS requests=%d; want one ordinary job result and no Force Cancel request", jobResultRequests, forceCancelHTTPSRequests)
	}
	if client.cfg.PendingJob != nil {
		t.Fatalf("starting-phase job journal remained after terminal result acknowledgement: %+v", client.cfg.PendingJob)
	}
	var tombstone agentNATSJobForceCancelMessage
	found, err := journal.GetJSON(agentNATSForceCancelKeyPrefix+requestID, &tombstone)
	if err != nil || !found || tombstone != control {
		t.Fatalf("Force Cancel tombstone was not retained pending NATS acknowledgement: found=%t value=%+v err=%v", found, tombstone, err)
	}
}

func TestAgentRestartDuringExecutionCannotClaimForceCancelStoppedWithoutProcessProof(t *testing.T) {
	const deviceID = "55555555-5555-4555-8555-555555555555"
	const jobID = "33333333-3333-4333-8333-333333333333"
	const claimID = "44444444-4444-4444-8444-444444444444"
	const requestID = "22222222-2222-4222-8222-222222222222"
	const messageID = "11111111-1111-4111-8111-111111111111"
	journal, err := agentstate.Open(filepath.Join(t.TempDir(), "force-cancel-executing-restart.db"), bytes.Repeat([]byte{0x27}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	pending := &PendingJob{ID: jobID, ClaimID: claimID, Action: "patch.install", Attempt: 1, Phase: "executing"}
	if err := journal.PutJSON("pending_job", pending); err != nil {
		t.Fatal(err)
	}
	control := agentNATSJobForceCancelMessage{
		ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSJobForceCancelType,
		MessageID: messageID, RequestID: requestID, JobID: jobID, ClaimID: claimID,
		DeviceID: deviceID, Reason: "Terminate interrupted execution", RequestedAt: time.Now().UTC(),
	}
	if _, err := journal.PutJSONIfAbsent(agentNATSForceCancelKeyPrefix+requestID, control); err != nil {
		t.Fatal(err)
	}
	var jobStatus, jobError string
	jobResultRequests, forceCancelHTTPSRequests := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer force-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/result" {
			jobResultRequests++
			var result struct {
				ClaimID string `json:"claim_id"`
				Status string `json:"status"`
				Error string `json:"error"`
			}
			if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
				http.Error(w, "invalid job result", http.StatusBadRequest)
				return
			}
			jobStatus, jobError = result.Status, result.Error
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"recorded"}`))
			return
		}
		if strings.Contains(r.URL.Path, "force-cancel") {
			forceCancelHTTPSRequests++
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	client := &Client{cfg: Config{ServerURL: server.URL, DeviceID: deviceID, DeviceToken: "force-token", PendingJob: pending}, http: server.Client(), journal: journal}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.processForceCancel(ctx, control); err == nil || !strings.Contains(err.Error(), "NATS session is unavailable") {
		t.Fatalf("reconcile Force Cancel after execution restart = %v; want NATS retry requirement", err)
	}
	if jobStatus != "indeterminate" || jobError != "force_cancel_process_state_unknown" {
		t.Fatalf("restart terminal job result = %q/%q; want indeterminate/force_cancel_process_state_unknown", jobStatus, jobError)
	}
	if jobResultRequests != 1 || forceCancelHTTPSRequests != 0 {
		t.Fatalf("job-result HTTPS requests=%d Force Cancel HTTPS requests=%d; want one ordinary job result and no Force Cancel request", jobResultRequests, forceCancelHTTPSRequests)
	}
	if client.cfg.PendingJob != nil {
		t.Fatalf("uncertain execution journal not retired after terminal result acknowledgement: %+v", client.cfg.PendingJob)
	}
	var recovered agentNATSJobForceCancelMessage
	found, err := journal.GetJSON(agentNATSForceCancelKeyPrefix+requestID, &recovered)
	if err != nil || !found || recovered != control {
		t.Fatalf("Force Cancel tombstone not retained after NATS outcome unavailable: found=%t err=%v", found, err)
	}
}

func TestAgentNATSDeviceHeartbeatEnvelopeAndAcknowledgementAreStrict(t *testing.T) {
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	message, err := newAgentNATSDeviceHeartbeatMessage(
		"33333333-3333-4333-8333-333333333333",
		map[string]any{
			"hostname": "managed-linux-01",
			"os_family": "linux",
			"os_version": "Debian GNU/Linux 13 (trixie)",
		},
		now,
	)
	if err != nil {
		t.Fatalf("build device heartbeat: %v", err)
	}
	payload, err := encodeAgentNATSDeviceHeartbeat(message)
	if err != nil {
		t.Fatalf("encode device heartbeat: %v", err)
	}
	decoded, err := decodeAgentNATSDeviceHeartbeat(payload)
	if err != nil {
		t.Fatalf("decode device heartbeat: %v", err)
	}
	if decoded.MessageID != message.MessageID || decoded.DeviceID != message.DeviceID ||
		decoded.Hostname != message.Hostname || decoded.OSFamily != message.OSFamily ||
		decoded.OSVersion != message.OSVersion || !decoded.ReportedAt.Equal(now) {
		t.Fatalf("decoded device heartbeat = %+v, want %+v", decoded, message)
	}

	unknown := bytes.TrimSuffix(payload, []byte("}"))
	unknown = append(unknown, []byte(`,"unexpected":true}`)...)
	if _, err := decodeAgentNATSDeviceHeartbeat(unknown); err == nil {
		t.Fatal("unknown device heartbeat field was accepted")
	}
	if _, err := decodeAgentNATSDeviceHeartbeat(append(payload, []byte("{}")...)); err == nil {
		t.Fatal("trailing device heartbeat JSON was accepted")
	}

	invalid := message
	invalid.ProtocolVersion++
	if _, err := encodeAgentNATSDeviceHeartbeat(invalid); err == nil {
		t.Fatal("unsupported device heartbeat version was accepted")
	}
	invalid = message
	invalid.OSFamily = "linux.*"
	if _, err := encodeAgentNATSDeviceHeartbeat(invalid); err == nil {
		t.Fatal("device heartbeat accepted subject metacharacters in OS family")
	}
	invalid = message
	invalid.Hostname = strings.Repeat("h", agentNATSDeviceHostnameMaxBytes+1)
	if _, err := encodeAgentNATSDeviceHeartbeat(invalid); err == nil {
		t.Fatal("oversized device hostname was accepted")
	}

	ack := agentNATSDeviceHeartbeatAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceHeartbeatAckType,
		MessageID: message.MessageID,
		DeviceID: message.DeviceID,
		Accepted: true,
		HTTPStatus: http.StatusOK,
		Status: "ok",
		ServerTime: now.Add(time.Second),
	}
	ackPayload, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err := decodeAgentNATSDeviceHeartbeatAck(ackPayload)
	if err != nil {
		t.Fatalf("decode device heartbeat acknowledgement: %v", err)
	}
	if decodedAck.MessageID != message.MessageID || decodedAck.DeviceID != message.DeviceID ||
		!decodedAck.Accepted || decodedAck.Status != "ok" || !decodedAck.ServerTime.Equal(ack.ServerTime) {
		t.Fatalf("decoded device heartbeat ACK = %+v, want %+v", decodedAck, ack)
	}
	ackUnknown := bytes.TrimSuffix(ackPayload, []byte("}"))
	ackUnknown = append(ackUnknown, []byte(`,"unexpected":true}`)...)
	if _, err := decodeAgentNATSDeviceHeartbeatAck(ackUnknown); err == nil {
		t.Fatal("unknown device heartbeat acknowledgement field was accepted")
	}
	if _, err := decodeAgentNATSDeviceHeartbeatAck(append(ackPayload, []byte("{}")...)); err == nil {
		t.Fatal("trailing acknowledgement JSON was accepted")
	}
	ack.Accepted = false
	ack.HTTPStatus = http.StatusServiceUnavailable
	ack.Error = "database_error"
	ackPayload, err = json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err = decodeAgentNATSDeviceHeartbeatAck(ackPayload)
	if err != nil || decodedAck.Accepted || decodedAck.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("negative device heartbeat acknowledgement = %+v err=%v", decodedAck, err)
	}
}

func TestAgentDeviceHeartbeatRequiresNATSAndNeverFallsBackToHTTPS(t *testing.T) {
	var httpRequests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpRequests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := &Client{
		cfg: Config{ServerURL: server.URL, DeviceID: "33333333-3333-4333-8333-333333333333"},
		http: server.Client(),
	}
	if err := client.sendDeviceHeartbeat(context.Background()); err == nil {
		t.Fatal("device heartbeat succeeded without a certificate-authenticated NATS runtime")
	}
	if got := httpRequests; got != 0 {
		t.Fatalf("device heartbeat used HTTPS fallback %d times, want 0", got)
	}
}


func TestAgentNATSJobAcceptanceEnvelopeAndAcknowledgementAreStrictlyCorrelated(t *testing.T) {
	acceptedAt := time.Date(2026, 12, 10, 1, 0, 0, 123000000, time.UTC).Format(time.RFC3339Nano)
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "33333333-3333-4333-8333-333333333333",
		AcceptanceID: "44444444-4444-4444-8444-444444444444",
		AcceptedAt: acceptedAt,
		Phase: "received",
		Payload: map[string]any{"action": "inventory.refresh"},
	}
	message, err := newAgentNATSJobAcceptanceMessage(pending, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatalf("build NATS Job acceptance: %v", err)
	}
	payload, err := encodeAgentNATSJobAcceptance(message)
	if err != nil {
		t.Fatalf("encode NATS Job acceptance: %v", err)
	}
	var decoded agentNATSJobAcceptanceMessage
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.MessageID != message.MessageID || decoded.JobID != pending.ID ||
		decoded.ClaimID != pending.ClaimID || decoded.AcceptanceID != pending.AcceptanceID ||
		decoded.AcceptedAt != pending.AcceptedAt {
		t.Fatalf("NATS Job acceptance changed persisted receipt: %+v", decoded)
	}

	unknown := strings.TrimSuffix(string(payload), "}") + `,"unexpected":true}`
	var strict agentNATSJobAcceptanceMessage
	decoder := json.NewDecoder(bytes.NewBufferString(unknown))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&strict); err == nil {
		t.Fatal("unknown NATS Job acceptance field was accepted")
	}
	if _, err := encodeAgentNATSJobAcceptance(message); err != nil {
		t.Fatalf("valid acceptance rejected after strict decode check: %v", err)
	}
	if _, err := encodeAgentNATSJobAcceptance(agentNATSJobAcceptanceMessage{
		ProtocolVersion: message.ProtocolVersion + 1, Type: message.Type,
		MessageID: message.MessageID, DeviceID: message.DeviceID, JobID: message.JobID,
		ClaimID: message.ClaimID, AcceptanceID: message.AcceptanceID, AcceptedAt: message.AcceptedAt,
	}); err == nil {
		t.Fatal("unsupported Job acceptance version was accepted")
	}
	badTime := message
	badTime.AcceptedAt = "2026-12-10T01:00:00+00:00"
	if _, err := encodeAgentNATSJobAcceptance(badTime); err == nil {
		t.Fatal("non-canonical acceptance timestamp was accepted")
	}

	ack := agentNATSJobAcceptanceAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobAcceptanceAckType,
		MessageID: message.MessageID,
		DeviceID: message.DeviceID,
		JobID: message.JobID,
		ClaimID: message.ClaimID,
		AcceptanceID: message.AcceptanceID,
		AcceptedAt: message.AcceptedAt,
		Accepted: true,
		HTTPStatus: http.StatusOK,
		Status: "already_recorded",
	}
	ackPayload, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err := decodeAgentNATSJobAcceptanceAck(ackPayload)
	if err != nil {
		t.Fatalf("decode valid NATS acceptance ACK: %v", err)
	}
	if decodedAck.MessageID != message.MessageID || decodedAck.JobID != message.JobID ||
		decodedAck.ClaimID != message.ClaimID || decodedAck.AcceptanceID != pending.AcceptanceID ||
		decodedAck.AcceptedAt != pending.AcceptedAt || decodedAck.Status != "already_recorded" {
		t.Fatalf("NATS acceptance ACK did not echo the durable receipt: %+v", decodedAck)
	}
	ackUnknown := strings.TrimSuffix(string(ackPayload), "}") + `,"unexpected":true}`
	if _, err := decodeAgentNATSJobAcceptanceAck([]byte(ackUnknown)); err == nil {
		t.Fatal("unknown NATS acceptance ACK field was accepted")
	}
	if _, err := decodeAgentNATSJobAcceptanceAck(append(ackPayload, []byte("{}")...)); err == nil {
		t.Fatal("trailing NATS acceptance ACK JSON was accepted")
	}
	ack.Accepted = false
	ack.HTTPStatus = http.StatusGone
	ack.Error = "delivery_expired"
	ackPayload, err = json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err = decodeAgentNATSJobAcceptanceAck(ackPayload)
	if err != nil || decodedAck.Accepted || decodedAck.HTTPStatus != http.StatusGone {
		t.Fatalf("negative NATS acceptance ACK = %+v err=%v", decodedAck, err)
	}
}

func TestDurableJobAcceptanceRequiresNATSAndDoesNotFallBackToHTTPS(t *testing.T) {
	var httpRequests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpRequests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	configPath := privateAgentTestConfigPath(t, "agent-acceptance-no-fallback.json")
	client := &Client{
		cfg: Config{ServerURL: server.URL, DeviceID: "11111111-1111-4111-8111-111111111111",
			DeviceToken: "test-token"},
		http: server.Client(), configPath: configPath,
	}
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "33333333-3333-4333-8333-333333333333",
		Phase: "received", Payload: map[string]any{"action": "inventory.refresh"},
	}
	if err := client.acknowledgeDurableJobAcceptance(context.Background(), pending); err == nil {
		t.Fatal("durable acceptance succeeded without an authenticated NATS runtime")
	}
	if httpRequests != 0 {
		t.Fatalf("durable acceptance used HTTPS fallback %d times, want 0", httpRequests)
	}
	if pending.AcceptanceID == "" || pending.AcceptedAt == "" || pending.Phase != "received" {
		t.Fatalf("NATS outage lost the persisted acceptance receipt: %+v", pending)
	}
}


func TestAgentNATSJobStartedEnvelopeAndAcknowledgementAreStrict(t *testing.T) {
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "44444444-4444-4444-8444-444444444444",
		Phase: "starting",
		NATSStartMessageID: "11111111-1111-4111-8111-111111111111",
	}
	const deviceID = "33333333-3333-4333-8333-333333333333"
	payload, err := encodeAgentNATSJobStarted(pending, deviceID, time.Date(2026, 12, 10, 13, 0, 0, 123000000, time.UTC))
	if err != nil {
		t.Fatalf("encode Agent NATS Job-start: %v", err)
	}
	var message agentNATSJobStartedMessage
	if err := json.Unmarshal(payload, &message); err != nil {
		t.Fatal(err)
	}
	if err := validateAgentNATSJobStarted(message); err != nil {
		t.Fatalf("validate Agent NATS Job-start: %v", err)
	}
	invalidRequest := message
	invalidRequest.MessageID = "invalid"
	if err := validateAgentNATSJobStarted(invalidRequest); err == nil {
		t.Fatal("invalid Job-start request identity was accepted")
	}

	ack := agentNATSJobStartedAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobStartedAckType,
		MessageID: message.MessageID,
		JobID: message.JobID,
		ClaimID: message.ClaimID,
		DeviceID: message.DeviceID,
		Accepted: true,
		HTTPStatus: 200,
		Status: "recorded",
	}
	ackPayload, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAgentNATSJobStartedAck(ackPayload)
	if err != nil || decoded != ack {
		t.Fatalf("decode Job-start acknowledgement = %+v, err=%v", decoded, err)
	}
	if err := validateAgentNATSJobStartedAck(decoded, pending, deviceID); err != nil {
		t.Fatalf("valid correlated acknowledgement rejected: %v", err)
	}

	unknownAck := strings.TrimSuffix(string(ackPayload), "}") + `,"unexpected":true}`
	if _, err := decodeAgentNATSJobStartedAck([]byte(unknownAck)); err == nil {
		t.Fatal("unknown NATS Job-start acknowledgement field was accepted")
	}
	if _, err := decodeAgentNATSJobStartedAck(append(ackPayload, []byte("{}")...)); err == nil {
		t.Fatal("trailing NATS Job-start acknowledgement JSON was accepted")
	}
	if _, err := decodeAgentNATSJobStartedAck(make([]byte, agentNATSJobStartedMaxBytes+1)); err == nil {
		t.Fatal("oversized NATS Job-start acknowledgement was accepted")
	}

	for _, mutate := range []struct {
		name string
		change func(*agentNATSJobStartedAck)
	}{
		{"message ID", func(a *agentNATSJobStartedAck) { a.MessageID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }},
		{"job ID", func(a *agentNATSJobStartedAck) { a.JobID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }},
		{"claim ID", func(a *agentNATSJobStartedAck) { a.ClaimID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }},
		{"device ID", func(a *agentNATSJobStartedAck) { a.DeviceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }},
	} {
		t.Run("mismatched "+mutate.name, func(t *testing.T) {
			bad := ack
			mutate.change(&bad)
			if err := validateAgentNATSJobStartedAck(bad, pending, deviceID); err == nil {
				t.Fatal("mismatched Job-start acknowledgement was accepted")
			}
		})
	}

	negative := ack
	negative.Accepted = false
	negative.HTTPStatus = 409
	negative.Status = ""
	negative.Error = "stale_job_claim"
	if err := validateAgentNATSJobStartedAck(negative, pending, deviceID); err == nil {
		t.Fatal("negative NATS Job-start acknowledgement was accepted")
	} else {
		statusErr, ok := err.(*HTTPStatusError)
		if !ok || statusErr.StatusCode != 409 || statusErr.Code != "stale_job_claim" {
			t.Fatalf("negative acknowledgement error = %T %v", err, err)
		}
	}
	inconsistent := negative
	inconsistent.Accepted = true
	invalidAckPayload, _ := json.Marshal(inconsistent)
	if _, err := decodeAgentNATSJobStartedAck(invalidAckPayload); err == nil {
		t.Fatal("inconsistent NATS Job-start acknowledgement was accepted")
	}
}

func TestAgentNATSJobStartedMessageIDPersistsBeforeUnavailableTransport(t *testing.T) {
	var httpRequests int
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpRequests++
		w.WriteHeader(http.StatusOK)
	}))
	defer httpServer.Close()

	const deviceID = "33333333-3333-4333-8333-333333333333"
	configPath := privateAgentTestConfigPath(t, "agent-start-message.json")
	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: "44444444-4444-4444-8444-444444444444",
		Phase: "starting",
	}
	client := &Client{
		cfg: Config{ServerURL: httpServer.URL, DeviceID: deviceID, PendingJob: pending},
		http: httpServer.Client(),
		configPath: configPath,
		journal: journal,
	}
	err = client.sendJobStartedNATS(context.Background(), pending)
	if err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("unavailable NATS transport error = %v", err)
	}
	firstID := pending.NATSStartMessageID
	if !agentNATSResultUUIDPattern.MatchString(firstID) {
		t.Fatalf("stable Job-start message ID was not persisted before transport: %q", firstID)
	}
	var persisted PendingJob
	found, err := journal.GetJSON("pending_job", &persisted)
	if err != nil || !found || persisted.NATSStartMessageID != firstID {
		t.Fatalf("encrypted journal did not retain stable Job-start ID: found=%t persisted=%+v err=%v", found, persisted, err)
	}
	if httpRequests != 0 {
		t.Fatalf("Job-start acknowledgement used HTTPS fallback %d times, want 0", httpRequests)
	}
	if err := journal.Close(); err != nil {
		t.Fatalf("close first Agent journal: %v", err)
	}

	// Simulate a process restart and retry the same receipt with the same ID.
	reopened, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restarted := &Client{
		cfg: Config{ServerURL: httpServer.URL, DeviceID: deviceID},
		http: httpServer.Client(),
		configPath: configPath,
		journal: reopened,
	}
	if err := loadPendingJobFromJournal(restarted); err != nil {
		t.Fatalf("recover pending Job-start from encrypted journal: %v", err)
	}
	if restarted.cfg.PendingJob == nil || restarted.cfg.PendingJob.NATSStartMessageID != firstID {
		t.Fatalf("restart changed or lost stable Job-start ID: %+v", restarted.cfg.PendingJob)
	}
	err = restarted.sendJobStartedNATS(context.Background(), restarted.cfg.PendingJob)
	if err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("restarted Agent unavailable NATS transport error = %v", err)
	}
	if restarted.cfg.PendingJob.NATSStartMessageID != firstID {
		t.Fatalf("retry after restart changed Job-start ID: first=%s retry=%s", firstID, restarted.cfg.PendingJob.NATSStartMessageID)
	}
	if httpRequests != 0 {
		t.Fatalf("restarted Job-start acknowledgement used HTTPS fallback %d times, want 0", httpRequests)
	}
}


func validAgentNATSJobClaimFixture() agentNATSJobClaimRequest {
	return agentNATSJobClaimRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobClaimRequestType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		DeviceID: "22222222-2222-4222-8222-222222222222",
		RequestedAt: time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC),
	}
}

func TestAgentNATSJobClaimEnvelopeAndAcknowledgementAreStrict(t *testing.T) {
	request := validAgentNATSJobClaimFixture()
	payload, err := encodeAgentNATSJobClaimRequest(request)
	if err != nil {
		t.Fatalf("encode Agent NATS Job claim request: %v", err)
	}
	decoded, err := decodeAgentNATSJobClaimRequest(payload)
	if err != nil || decoded != request {
		t.Fatalf("decode Agent NATS Job claim request = %+v, err=%v", decoded, err)
	}
	unknownRequest := strings.TrimSuffix(string(payload), "}") + `, "unexpected":true}`
	if _, err := decodeAgentNATSJobClaimRequest([]byte(unknownRequest)); err == nil {
		t.Fatal("unknown Agent NATS Job claim request field was accepted")
	}
	if _, err := decodeAgentNATSJobClaimRequest(append(payload, []byte("{}")...)); err == nil {
		t.Fatal("trailing Agent NATS Job claim request JSON was accepted")
	}
	if _, err := decodeAgentNATSJobClaimRequest(make([]byte, agentNATSJobClaimMaxBytes+1)); err == nil {
		t.Fatal("oversized Agent NATS Job claim request was accepted")
	}
	invalidRequest := request
	invalidRequest.DeviceID = "not-a-device-id"
	if err := validateAgentNATSJobClaimRequest(invalidRequest); err == nil {
		t.Fatal("invalid Agent NATS Job claim request device was accepted")
	}

	ack := agentNATSJobClaimAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobClaimAckType,
		MessageID: request.MessageID,
		DeviceID: request.DeviceID,
		Accepted: true,
		HTTPStatus: http.StatusOK,
		Status: "claimed",
		Job: &agentNATSClaimedJob{
			ID: "33333333-3333-4333-8333-333333333333",
			Action: "inventory.refresh",
			ClaimID: "44444444-4444-4444-8444-444444444444",
			Attempt: 1,
			Payload: map[string]any{"categories": []any{"os"}},
		},
	}
	ackPayload, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err := decodeAgentNATSJobClaimAck(ackPayload)
	if err != nil || decodedAck.Job == nil || decodedAck.Job.ID != ack.Job.ID {
		t.Fatalf("decode valid Agent NATS Job claim acknowledgement = %+v, err=%v", decodedAck, err)
	}
	if err := validateAgentNATSJobClaimCorrelation(decodedAck, request.MessageID, request.DeviceID); err != nil {
		t.Fatalf("valid claim acknowledgement correlation rejected: %v", err)
	}
	unknownAck := strings.TrimSuffix(string(ackPayload), "}") + `, "unexpected":true}`
	if _, err := decodeAgentNATSJobClaimAck([]byte(unknownAck)); err == nil {
		t.Fatal("unknown Agent NATS Job claim acknowledgement field was accepted")
	}
	if _, err := decodeAgentNATSJobClaimAck(append(ackPayload, []byte("{}")...)); err == nil {
		t.Fatal("trailing Agent NATS Job claim acknowledgement JSON was accepted")
	}
	if _, err := decodeAgentNATSJobClaimAck(make([]byte, agentNATSJobClaimMaxBytes+1)); err == nil {
		t.Fatal("oversized Agent NATS Job claim acknowledgement was accepted")
	}
	for _, mutate := range []struct {
		name string
		change func(*agentNATSJobClaimAck)
	}{
		{"message ID", func(a *agentNATSJobClaimAck) { a.MessageID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }},
		{"device ID", func(a *agentNATSJobClaimAck) { a.DeviceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }},
	} {
		t.Run("mismatched "+mutate.name, func(t *testing.T) {
			bad := decodedAck
			mutate.change(&bad)
			if err := validateAgentNATSJobClaimCorrelation(bad, request.MessageID, request.DeviceID); err == nil {
				t.Fatal("mismatched claim acknowledgement was accepted")
			}
		})
	}
	emptyAck := agentNATSJobClaimAck{
		ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSJobClaimAckType,
		MessageID: request.MessageID, DeviceID: request.DeviceID,
		Accepted: true, HTTPStatus: http.StatusOK, Status: "empty",
	}
	if _, err := decodeAgentNATSJobClaimAck(marshalAgentNATSClaimFixture(t, emptyAck)); err != nil {
		t.Fatalf("decode valid empty claim acknowledgement: %v", err)
	}
	expiredAck := agentNATSJobClaimAck{
		ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSJobClaimAckType,
		MessageID: request.MessageID, DeviceID: request.DeviceID,
		Accepted: false, HTTPStatus: http.StatusConflict, Error: "claim_request_expired",
	}
	if _, err := decodeAgentNATSJobClaimAck(marshalAgentNATSClaimFixture(t, expiredAck)); err != nil {
		t.Fatalf("decode valid expired-claim acknowledgement: %v", err)
	}
	invalid := emptyAck
	invalid.Accepted = false
	if _, err := decodeAgentNATSJobClaimAck(marshalAgentNATSClaimFixture(t, invalid)); err == nil {
		t.Fatal("inconsistent empty claim acknowledgement was accepted")
	}
}

func marshalAgentNATSClaimFixture(t *testing.T, value any) []byte {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestAgentNATSJobClaimRequestIDPersistsAndRetriesWithoutHTTPSFallback(t *testing.T) {
	var httpRequests int
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpRequests++
		w.WriteHeader(http.StatusOK)
	}))
	defer httpServer.Close()

	const deviceID = "22222222-2222-4222-8222-222222222222"
	configPath := privateAgentTestConfigPath(t, "agent-claim-request.json")
	client := &Client{
		cfg: Config{ServerURL: httpServer.URL, DeviceID: deviceID},
		http: httpServer.Client(),
		configPath: configPath,
	}
	_, err := client.claimNextJobNATS(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("unavailable NATS claim transport error = %v", err)
	}
	firstID := client.cfg.NATSClaimRequestID
	if !agentNATSResultUUIDPattern.MatchString(firstID) {
		t.Fatalf("stable claim request ID was not persisted: %q", firstID)
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var persisted Config
	if err := json.Unmarshal(configBytes, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.NATSClaimRequestID != firstID {
		t.Fatalf("config did not retain stable NATS claim request ID: persisted=%q first=%q", persisted.NATSClaimRequestID, firstID)
	}
	if httpRequests != 0 {
		t.Fatalf("NATS claim outage used HTTPS fallback %d times, want 0", httpRequests)
	}

	// A simulated process restart reloads the exact request ID from the
	// Agent config. It must be replayed rather than generating another claim.
	restarted := &Client{cfg: persisted, http: httpServer.Client(), configPath: configPath}
	_, err = restarted.claimNextJobNATS(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("restarted NATS claim transport error = %v", err)
	}
	if restarted.cfg.NATSClaimRequestID != firstID {
		t.Fatalf("restart changed the persisted claim request ID: first=%s retry=%s", firstID, restarted.cfg.NATSClaimRequestID)
	}
	if httpRequests != 0 {
		t.Fatalf("restarted NATS claim outage used HTTPS fallback %d times, want 0", httpRequests)
	}
}

func TestAgentNATSJobClaimEmptyAndExpiredResponsesClearRequestID(t *testing.T) {
	const deviceID = "22222222-2222-4222-8222-222222222222"
	for _, tc := range []struct {
		name string
		ack agentNATSJobClaimAck
	}{
		{
			name: "empty",
			ack: agentNATSJobClaimAck{
				ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSJobClaimAckType,
				MessageID: "11111111-1111-4111-8111-111111111111", DeviceID: deviceID,
				Accepted: true, HTTPStatus: http.StatusOK, Status: "empty",
			},
		},
		{
			name: "expired",
			ack: agentNATSJobClaimAck{
				ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSJobClaimAckType,
				MessageID: "11111111-1111-4111-8111-111111111111", DeviceID: deviceID,
				Accepted: false, HTTPStatus: http.StatusConflict, Error: "claim_request_expired",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := privateAgentTestConfigPath(t, "agent-claim-clear-"+tc.name+".json")
			client := &Client{cfg: Config{DeviceID: deviceID, NATSClaimRequestID: tc.ack.MessageID}, configPath: path}
			if err := client.clearNATSClaimRequestID(); err != nil {
				t.Fatal(err)
			}
			if client.cfg.NATSClaimRequestID != "" {
				t.Fatalf("claim request ID was not cleared: %q", client.cfg.NATSClaimRequestID)
			}
		})
	}
}
