package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestCancellationTombstonesBlockNewJobsUntilServerConfirmsRetirement(t *testing.T) {
	configPath := filepath.Join(privateAgentStateTestDir(t), "agent.json")
	journal, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	defer journal.Close()

	const deviceID = "11111111-1111-4111-8111-111111111111"
	const jobID = "job-1"
	const claimID = "12345678-1234-1234-1234-123456789012"
	tombstone := ClaimTombstone{
		JobID: jobID, ClaimID: claimID, Phase: "received",
		JournalAction: "retire_if_not_started", CreatedAt: time.Now().UTC(),
	}
	if err := journal.PutJSON(claimTombstoneKey(jobID, claimID), tombstone); err != nil { t.Fatal(err) }

	journalAction := "retain"
	claimCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/devices/" + deviceID + "/heartbeat":
			w.WriteHeader(http.StatusNoContent)
		case "/api/v1/devices/" + deviceID + "/jobs/" + jobID + "/claims/" + claimID:
			t.Error("claim tombstone resolution unexpectedly used HTTPS")
			http.Error(w, "HTTPS claim resolution is disabled", http.StatusGone)
		case "/api/v1/devices/" + deviceID + "/jobs/next":
			t.Error("Job claim acquisition unexpectedly used HTTPS")
			http.Error(w, "HTTPS claim is disabled", http.StatusGone)
		case "/api/v1/devices/" + deviceID + "/force-cancellations":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}, "count": 0})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := &Client{
		cfg: Config{
			ServerURL: server.URL, DeviceID: deviceID, DeviceToken: "test-token",
			InventoryIntervalSeconds: 3600,
		},
		http: server.Client(), journal: journal, nextInventoryAt: time.Now().Add(time.Hour),
		deviceHeartbeatNATSOverride: acceptTestDeviceHeartbeat,
		jobClaimResolutionNATSOverride: func(context.Context, *Client, string, string) (string, error) {
			return journalAction, nil
		},
		jobClaimNATSOverride: func(context.Context, *Client) (*PendingJob, error) {
			claimCalls++
			return nil, nil
		},
	}
	if err := client.cycle(context.Background()); err == nil {
		t.Fatal("unresolved tombstone did not block the cycle")
	}
	if claimCalls != 0 {
		t.Fatalf("ordinary NATS claims were requested before tombstone reconciliation: calls=%d", claimCalls)
	}
	var stored ClaimTombstone
	found, err := journal.GetJSON(claimTombstoneKey(jobID, claimID), &stored)
	if err != nil || !found {
		t.Fatalf("unresolved tombstone was lost: found=%v err=%v", found, err)
	}

	journalAction = "retire"
	if err := client.cycle(context.Background()); err != nil {
		t.Fatalf("cycle did not proceed after explicit server retirement: %v", err)
	}
	if claimCalls != 1 {
		t.Fatalf("ordinary NATS claim was not requested after reconciliation: calls=%d", claimCalls)
	}
	found, err = journal.GetJSON(claimTombstoneKey(jobID, claimID), &stored)
	if err != nil { t.Fatal(err) }
	if found { t.Fatal("server-confirmed tombstone was not retired") }
}

func TestServerAuthorizedPendingJobRetirementPersistsTombstone(t *testing.T) {
	const deviceID = "device-2"
	const jobID = "job-2"
	const claimID = "22345678-1234-1234-1234-123456789012"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/claims/"+claimID {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"journal_action":"retire"})
	}))
	defer server.Close()
	journal, err := openAgentStateJournal(filepath.Join(privateAgentStateTestDir(t), "agent.json"))
	if err != nil { t.Fatal(err) }
	defer journal.Close()
	pending := &PendingJob{ID: jobID, ClaimID: claimID, Phase: "running"}
	client := &Client{
		cfg: Config{ServerURL: server.URL, DeviceID: deviceID, DeviceToken: "test-token", PendingJob: pending},
		http: server.Client(), journal: journal,
		jobClaimResolutionNATSOverride: func(context.Context, *Client, string, string) (string, error) { return "retire", nil },
	}
	retired, err := client.retirePendingJobAfterServerResolution(context.Background(), pending)
	if err != nil || !retired {
		t.Fatalf("server-authorized claim was not retired: retired=%v err=%v", retired, err)
	}
	if client.cfg.PendingJob != nil { t.Fatal("pending job remains after server-authorized retirement") }
	var tombstone ClaimTombstone
	found, err := journal.GetJSON(claimTombstoneKey(jobID, claimID), &tombstone)
	if err != nil || !found {
		t.Fatalf("retirement tombstone was not durably stored: found=%v err=%v", found, err)
	}
	if tombstone.JournalAction != "retire" || tombstone.Phase != "running" {
		t.Fatalf("unexpected tombstone contents: %#v", tombstone)
	}
}
