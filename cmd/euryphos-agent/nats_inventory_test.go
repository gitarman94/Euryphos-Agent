package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAgentNATSInventoryUploadCompressionAndAcknowledgementAreStrict(t *testing.T) {
	const deviceID = "22222222-2222-4222-8222-222222222222"
	observedAt := time.Date(2026, 12, 10, 17, 30, 0, 0, time.UTC)
	value := map[string]any{
		"collection_status": "collected",
		"hostname": "inventory-host",
		"software": strings.Repeat("stable-inventory-data-", 10000),
	}
	pending, err := newPendingInventoryUpload(deviceID, "system", value, observedAt)
	if err != nil {
		t.Fatalf("create pending inventory upload: %v", err)
	}
	wire, err := encodeAgentNATSInventoryUpload(pending)
	if err != nil {
		t.Fatalf("encode Agent NATS inventory upload: %v", err)
	}
	if len(wire) == 0 || len(wire) > agentNATSInventoryUploadMaxBytes {
		t.Fatalf("NATS inventory frame length=%d exceeds limit", len(wire))
	}
	var message agentNATSInventoryUploadMessage
	if err := json.Unmarshal(wire, &message); err != nil {
		t.Fatal(err)
	}
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSInventoryUploadType ||
		message.MessageID != pending.MessageID || message.DeviceID != pending.DeviceID ||
		message.Category != pending.Category || !message.ObservedAt.Equal(pending.ObservedAt) ||
		message.PayloadSHA256 != pending.PayloadSHA256 || message.PayloadEncoding != "gzip+base64" {
		t.Fatalf("encoded NATS inventory message mismatch: %+v", message)
	}
	compressed, err := base64.StdEncoding.DecodeString(message.PayloadBase64)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	decodedPayload, err := io.ReadAll(io.LimitReader(reader, agentNATSInventoryPayloadMaxBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decodedPayload, pending.Payload) ||
		agentNATSInventoryPayloadSHA256(decodedPayload) != pending.PayloadSHA256 {
		t.Fatal("compressed NATS inventory payload did not round-trip")
	}

	ack := agentNATSInventoryUploadAck{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSInventoryUploadAckType,
		MessageID: pending.MessageID,
		DeviceID: pending.DeviceID,
		Category: pending.Category,
		ObservedAt: pending.ObservedAt,
		PayloadSHA256: pending.PayloadSHA256,
		Accepted: true,
		HTTPStatus: http.StatusAccepted,
		Status: "recorded",
	}
	ackPayload, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	decodedAck, err := decodeAgentNATSInventoryUploadAck(ackPayload)
	if err != nil {
		t.Fatalf("decode valid inventory acknowledgement: %v", err)
	}
	if err := validateAgentNATSInventoryUploadCorrelation(decodedAck, pending); err != nil {
		t.Fatalf("valid NATS inventory acknowledgement correlation rejected: %v", err)
	}
	for _, mutate := range []struct {
		name string
		change func(*agentNATSInventoryUploadAck)
	}{
		{"message ID", func(a *agentNATSInventoryUploadAck) { a.MessageID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }},
		{"device ID", func(a *agentNATSInventoryUploadAck) { a.DeviceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" }},
		{"category", func(a *agentNATSInventoryUploadAck) { a.Category = "network" }},
		{"digest", func(a *agentNATSInventoryUploadAck) { a.PayloadSHA256 = strings.Repeat("0", 64) }},
	} {
		t.Run("mismatched "+mutate.name, func(t *testing.T) {
			bad := decodedAck
			mutate.change(&bad)
			if err := validateAgentNATSInventoryUploadCorrelation(bad, pending); err == nil {
				t.Fatal("mismatched inventory acknowledgement was accepted")
			}
		})
	}
	unknown := strings.TrimSuffix(string(ackPayload), "}") + `, "unexpected":true}`
	if _, err := decodeAgentNATSInventoryUploadAck([]byte(unknown)); err == nil {
		t.Fatal("unknown NATS inventory acknowledgement field was accepted")
	}
	if _, err := decodeAgentNATSInventoryUploadAck(append(ackPayload, []byte("{}")...)); err == nil {
		t.Fatal("trailing NATS inventory acknowledgement JSON was accepted")
	}
	if _, err := decodeAgentNATSInventoryUploadAck(make([]byte, (4<<10)+1)); err == nil {
		t.Fatal("oversized NATS inventory acknowledgement was accepted")
	}
	staleAck := ack
	staleAck.Status = "stale_ignored"
	if err := validateAgentNATSInventoryUploadCorrelation(staleAck, pending); err != nil {
		t.Fatalf("terminal stale-snapshot acknowledgement was rejected: %v", err)
	}
}

func TestAgentNATSInventoryJournalRetainsSnapshotAcrossLostReplyAndRestart(t *testing.T) {
	var httpRequests int
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpRequests++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer httpServer.Close()

	const deviceID = "22222222-2222-4222-8222-222222222222"
	configPath := privateAgentTestConfigPath(t, "agent-inventory-journal.json")
	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	client := &Client{
		cfg: Config{ServerURL: httpServer.URL, DeviceID: deviceID},
		http: httpServer.Client(),
		configPath: configPath,
		journal: journal,
	}
	pending, err := newPendingInventoryUpload(deviceID, "services", map[string]any{
		"collection_status": "collected",
		"manager": "systemd",
		"services": []any{map[string]any{"key": "sshd.service"}},
	}, time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.queueInventoryUploadNATS(pending); err != nil {
		t.Fatalf("persist pending inventory snapshot: %v", err)
	}
	if err := client.flushPendingInventoryUploadsNATS(context.Background()); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("NATS outage did not retain pending inventory: %v", err)
	}
	key, err := inventoryJournalKey(pending.Category)
	if err != nil {
		t.Fatal(err)
	}
	var stored PendingInventoryUpload
	found, err := journal.GetJSON(key, &stored)
	if err != nil || !found || stored.MessageID != pending.MessageID ||
		stored.PayloadSHA256 != pending.PayloadSHA256 || !bytes.Equal(stored.Payload, pending.Payload) {
		t.Fatalf("encrypted journal did not preserve exact pending snapshot: found=%t stored=%+v err=%v", found, stored, err)
	}
	if httpRequests != 0 {
		t.Fatalf("NATS outage caused %d HTTPS inventory fallback requests, want 0", httpRequests)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	restarted := &Client{
		cfg: Config{ServerURL: httpServer.URL, DeviceID: deviceID},
		http: httpServer.Client(),
		configPath: configPath,
		journal: reopened,
	}
	if err := restarted.flushPendingInventoryUploadsNATS(context.Background()); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("restarted Agent did not retry pending inventory through NATS: %v", err)
	}
	var afterRestart PendingInventoryUpload
	found, err = reopened.GetJSON(key, &afterRestart)
	if err != nil || !found || afterRestart.MessageID != pending.MessageID ||
		!bytes.Equal(afterRestart.Payload, pending.Payload) {
		t.Fatalf("Agent restart changed the pending inventory snapshot: found=%t value=%+v err=%v", found, afterRestart, err)
	}
	if httpRequests != 0 {
		t.Fatalf("restarted NATS outage caused %d HTTPS inventory fallback requests, want 0", httpRequests)
	}

	restarted.inventoryNATSOverride = func(_ context.Context, _ *Client, got PendingInventoryUpload) error {
		if got.MessageID != pending.MessageID || got.PayloadSHA256 != pending.PayloadSHA256 ||
			!bytes.Equal(got.Payload, pending.Payload) {
			t.Errorf("retry changed pending inventory: got=%+v want=%+v", got, pending)
		}
		return nil
	}
	if err := restarted.flushPendingInventoryUploadsNATS(context.Background()); err != nil {
		t.Fatalf("acknowledged inventory retry: %v", err)
	}
	keys, err := reopened.KeysWithPrefix(agentNATSInventoryJournalPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Fatalf("acknowledged inventory snapshots were not retired: %v", keys)
	}
	if httpRequests != 0 {
		t.Fatalf("inventory journal retry used HTTPS %d times, want 0", httpRequests)
	}
}

func TestAgentNATSInventoryUploadUsesOnlyNATSOverrideInCycleFixture(t *testing.T) {
	var categories []string
	client := &Client{
		cfg: Config{DeviceID: "22222222-2222-4222-8222-222222222222"},
		inventoryNATSOverride: func(_ context.Context, _ *Client, pending PendingInventoryUpload) error {
			if pending.MessageID == "" || pending.PayloadSHA256 == "" || !json.Valid(pending.Payload) {
				t.Errorf("invalid pending NATS inventory upload: %+v", pending)
			}
			categories = append(categories, pending.Category)
			return nil
		},
	}
	if err := client.uploadInventory(context.Background()); err != nil {
		t.Fatalf("upload inventory through NATS test seam: %v", err)
	}
	want := []string{"system", "network", "storage", "services", "software"}
	if !reflect.DeepEqual(categories, want) {
		t.Fatalf("NATS inventory categories = %#v, want %#v", categories, want)
	}
}
