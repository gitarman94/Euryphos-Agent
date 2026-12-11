package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCancellationTombstonesBlockNewJobsUntilServerConfirmsRetirementOverNATS(t *testing.T) {
	configPath := filepath.Join(privateAgentStateTestDir(t), "agent.json")
	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	const deviceID = "11111111-1111-4111-8111-111111111111"
	const jobID = "22222222-2222-4222-8222-222222222222"
	const claimID = "33333333-3333-4333-8333-333333333333"
	tombstone := ClaimTombstone{
		JobID: jobID, ClaimID: claimID, Phase: "received",
		JournalAction: "retire_if_not_started", CreatedAt: time.Now().UTC(),
	}
	if err := journal.PutJSON(claimTombstoneKey(jobID, claimID), tombstone); err != nil {
		t.Fatal(err)
	}

	journalAction := "retain"
	claimCalls, claimHTTPSCalls := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/claims/") {
			claimHTTPSCalls++
			http.Error(w, "claim resolution must use NATS", http.StatusGone)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	client := &Client{
		cfg: Config{
			ServerURL: server.URL, DeviceID: deviceID, DeviceToken: "test-token",
			InventoryIntervalSeconds: 3600,
		},
		http: server.Client(), journal: journal, nextInventoryAt: time.Now().Add(time.Hour),
		deviceHeartbeatNATSOverride: acceptTestDeviceHeartbeat,
		jobClaimResolutionNATSOverride: func(_ context.Context, _ *Client, gotJobID, gotClaimID string) (string, error) {
			if gotJobID != jobID || gotClaimID != claimID {
				t.Fatalf("NATS claim-resolution identity = %s/%s; want %s/%s", gotJobID, gotClaimID, jobID, claimID)
			}
			return journalAction, nil
		},
		jobClaimNATSOverride: func(context.Context, *Client) (*PendingJob, error) {
			claimCalls++
			return nil, nil
		},
	}

	if err := client.cycle(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "ordinary queued work is blocked") {
		t.Fatalf("unresolved NATS tombstone did not block the cycle: %v", err)
	}
	if claimCalls != 0 {
		t.Fatalf("ordinary NATS claims were requested before tombstone reconciliation: calls=%d", claimCalls)
	}
	if claimHTTPSCalls != 0 {
		t.Fatalf("claim resolution used HTTPS %d times", claimHTTPSCalls)
	}
	var stored ClaimTombstone
	found, err := journal.GetJSON(claimTombstoneKey(jobID, claimID), &stored)
	if err != nil || !found {
		t.Fatalf("unresolved tombstone was lost: found=%v err=%v", found, err)
	}

	journalAction = "retire"
	if err := client.cycle(context.Background()); err != nil {
		t.Fatalf("cycle did not proceed after explicit NATS retirement: %v", err)
	}
	if claimCalls != 1 {
		t.Fatalf("ordinary NATS claim was not requested after reconciliation: calls=%d", claimCalls)
	}
	if claimHTTPSCalls != 0 {
		t.Fatalf("claim resolution used HTTPS %d times", claimHTTPSCalls)
	}
	found, err = journal.GetJSON(claimTombstoneKey(jobID, claimID), &stored)
	if err != nil {
		t.Fatal(err)
	}
	if found {
		t.Fatal("Server-confirmed tombstone was not retired")
	}
}

func TestServerAuthorizedPendingJobRetirementPersistsTombstoneOverNATS(t *testing.T) {
	const deviceID = "11111111-1111-4111-8111-111111111111"
	const jobID = "22222222-2222-4222-8222-222222222222"
	const claimID = "44444444-4444-4444-8444-444444444444"
	journal, err := openAgentStateJournal(filepath.Join(privateAgentStateTestDir(t), "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	pending := &PendingJob{ID: jobID, ClaimID: claimID, Phase: "running"}
	client := &Client{
		cfg: Config{DeviceID: deviceID, PendingJob: pending},
		journal: journal,
		jobClaimResolutionNATSOverride: func(_ context.Context, _ *Client, gotJobID, gotClaimID string) (string, error) {
			if gotJobID != jobID || gotClaimID != claimID {
				t.Fatalf("NATS claim-resolution identity = %s/%s; want %s/%s", gotJobID, gotClaimID, jobID, claimID)
			}
			return "retire", nil
		},
	}
	retired, err := client.retirePendingJobAfterServerResolution(context.Background(), pending)
	if err != nil || !retired {
		t.Fatalf("Server-authorized NATS claim was not retired: retired=%v err=%v", retired, err)
	}
	if client.cfg.PendingJob != nil {
		t.Fatal("pending Job remains after Server-authorized retirement")
	}
	var tombstone ClaimTombstone
	found, err := journal.GetJSON(claimTombstoneKey(jobID, claimID), &tombstone)
	if err != nil || !found {
		t.Fatalf("retirement tombstone was not durably stored: found=%v err=%v", found, err)
	}
	if tombstone.JournalAction != "retire" || tombstone.Phase != "running" {
		t.Fatalf("unexpected tombstone contents: %#v", tombstone)
	}
}

func TestClaimResolutionRetireIfNotStartedNeverRetiresRunningJournal(t *testing.T) {
	const deviceID = "11111111-1111-4111-8111-111111111111"
	const jobID = "22222222-2222-4222-8222-222222222222"
	const claimID = "55555555-5555-4555-8555-555555555555"
	journal, err := openAgentStateJournal(filepath.Join(privateAgentStateTestDir(t), "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	pending := &PendingJob{ID: jobID, ClaimID: claimID, Phase: "executing"}
	client := &Client{
		cfg: Config{DeviceID: deviceID, PendingJob: pending},
		journal: journal,
		jobClaimResolutionNATSOverride: func(context.Context, *Client, string, string) (string, error) {
			return "retire_if_not_started", nil
		},
	}
	retired, err := client.retirePendingJobAfterServerResolution(context.Background(), pending)
	if err != nil {
		t.Fatal(err)
	}
	if retired || client.cfg.PendingJob != pending {
		t.Fatalf("retire_if_not_started incorrectly retired an executing claim: retired=%t pending=%+v", retired, client.cfg.PendingJob)
	}
	var tombstone ClaimTombstone
	found, err := journal.GetJSON(claimTombstoneKey(jobID, claimID), &tombstone)
	if err != nil || found {
		t.Fatalf("unauthorized executing-claim tombstone was written: found=%t err=%v", found, err)
	}
}
