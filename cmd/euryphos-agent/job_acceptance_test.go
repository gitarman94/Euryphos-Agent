package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func privateAgentTestConfigPath(t *testing.T, filename string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatalf("restrict test Agent state directory: %v", err)
	}
	return filepath.Join(dir, filename)
}

func TestDurableJobAcceptanceRetriesSamePersistedReceiptAfterRestart(t *testing.T) {
	configPath := privateAgentTestConfigPath(t, "agent.json")
	const deviceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const jobID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	const claimID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	var firstAcceptanceID, firstAcceptedAt string
	var calls int

	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		cfg: Config{
			DeviceID: deviceID,
			DeviceToken: "agent-acceptance-token",
			PendingJob: &PendingJob{
				ID: jobID, ClaimID: claimID, Action: "service.control", Attempt: 1, Phase: "received",
				Payload: map[string]any{"service_name": "sshd", "operation": "restart"},
			},
		},
		configPath: configPath,
		journal: journal,
		jobAcceptanceNATSOverride: func(_ context.Context, _ *Client, pending *PendingJob) error {
			calls++
			var persisted PendingJob
			found, err := journal.GetJSON("pending_job", &persisted)
			if err != nil || !found || persisted.AcceptanceID != pending.AcceptanceID ||
				persisted.AcceptedAt != pending.AcceptedAt || persisted.Phase != "received" ||
				persisted.Payload["service_name"] != "sshd" {
				return errors.New("acceptance was not durably persisted before NATS request")
			}
			firstAcceptanceID, firstAcceptedAt = pending.AcceptanceID, pending.AcceptedAt
			if calls == 1 {
				return errors.New("simulated lost NATS acknowledgement")
			}
			if pending.AcceptanceID != firstAcceptanceID || pending.AcceptedAt != firstAcceptedAt {
				return errors.New("retry changed durable NATS acceptance identity")
			}
			return nil
		},
	}
	if err := client.persistConfig(); err != nil {
		t.Fatal(err)
	}
	if err := client.acknowledgeDurableJobAcceptance(context.Background(), client.cfg.PendingJob); err == nil {
		t.Fatal("first NATS acknowledgement should be lost")
	}
	if client.cfg.PendingJob.AcceptanceID == "" || client.cfg.PendingJob.AcceptedAt == "" ||
		client.cfg.PendingJob.Phase != "received" {
		t.Fatalf("lost NATS response discarded durable acceptance identity: %#v", client.cfg.PendingJob)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restarted := &Client{
		cfg: Config{DeviceID: deviceID, DeviceToken: "agent-acceptance-token"},
		configPath: configPath,
		journal: reopened,
	}
	if err := loadPendingJobFromJournal(restarted); err != nil {
		t.Fatal(err)
	}
	if restarted.cfg.PendingJob == nil {
		t.Fatal("restart lost pending job")
	}
	restarted.jobAcceptanceNATSOverride = func(_ context.Context, _ *Client, pending *PendingJob) error {
		calls++
		if pending.AcceptanceID != firstAcceptanceID || pending.AcceptedAt != firstAcceptedAt {
			return errors.New("restart changed durable NATS acceptance identity")
		}
		return nil
	}
	if err := restarted.acknowledgeDurableJobAcceptance(context.Background(), restarted.cfg.PendingJob); err != nil {
		t.Fatalf("retry durable acceptance over NATS after restart: %v", err)
	}
	if calls != 2 || restarted.cfg.PendingJob.Phase != "accepted" ||
		restarted.cfg.PendingJob.AcceptanceID != firstAcceptanceID ||
		restarted.cfg.PendingJob.AcceptedAt != firstAcceptedAt {
		t.Fatalf("acceptance retry state incorrect: calls=%d pending=%#v", calls, restarted.cfg.PendingJob)
	}
}

func TestCycleAcceptsPersistedClaimBeforeStartAndNeverRepolls(t *testing.T) {
	configPath := privateAgentTestConfigPath(t, "agent-cycle-acceptance.json")
	const deviceID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	const jobID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	const claimID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
	var events []string
	var claims int

	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	client := &Client{
		cfg: Config{
			DeviceID: deviceID, DeviceToken: "cycle-acceptance-token",
			IntervalSeconds: 30, InventoryIntervalSeconds: 900,
			PendingJob: &PendingJob{
				ID: jobID, ClaimID: claimID, Action: "unsupported.test", Attempt: 1, Phase: "received",
				Payload: map[string]any{"test_action": "unsupported"},
			},
		},
		configPath: configPath,
		journal: journal,
		deviceHeartbeatNATSOverride: func(context.Context, map[string]any) error { return nil },
		jobAcceptanceNATSOverride: func(_ context.Context, _ *Client, pending *PendingJob) error {
			var stored PendingJob
			found, err := journal.GetJSON("pending_job", &stored)
			if err != nil || !found || stored.AcceptanceID != pending.AcceptanceID ||
				stored.Payload["test_action"] != "unsupported" {
				return errors.New("pending claim was not durably recorded before NATS acceptance")
			}
			events = append(events, "accepted")
			return nil
		},
		jobStartedNATSOverride: func(_ context.Context, _ *Client, _ *PendingJob) error {
			events = append(events, "result:started")
			return nil
		},
		jobProgressNATSOverride: func(_ context.Context, _ *Client, pending *PendingJob, progress PendingJobProgress) error {
			if pending.ID != jobID || pending.ClaimID != claimID || progress.MessageID == "" || progress.Sequence == 0 {
				return errors.New("invalid NATS progress")
			}
			return nil
		},
		jobResultNATSOverride: func(_ context.Context, _ *Client, pending *PendingJob) error {
			if pending.ID != jobID || pending.ClaimID != claimID || pending.Status != "failed" {
				return errors.New("invalid NATS result")
			}
			events = append(events, "result:"+pending.Status)
			return nil
		},
		jobClaimNATSOverride: func(context.Context, *Client) (*PendingJob, error) {
			claims++
			return nil, nil
		},
	}
	if err := client.persistConfig(); err != nil {
		t.Fatal(err)
	}
	if err := client.cycle(context.Background()); err != nil {
		t.Fatalf("NATS-only cycle failed: %v", err)
	}
	if claims != 0 {
		t.Fatalf("Agent claimed new work %d times before resolving pending claim", claims)
	}
	if len(events) < 3 || events[0] != "accepted" || events[1] != "result:started" ||
		events[len(events)-1] != "result:failed" {
		t.Fatalf("durable acceptance did not precede NATS start/result: %#v", events)
	}
	if client.cfg.PendingJob != nil {
		t.Fatalf("completed pending claim remains: %#v", client.cfg.PendingJob)
	}
	var cleared PendingJob
	found, err := journal.GetJSON("pending_job", &cleared)
	if err != nil || found {
		t.Fatalf("completed claim remains in encrypted journal: found=%t err=%v", found, err)
	}
	if !reflect.DeepEqual(events[:2], []string{"accepted", "result:started"}) {
		t.Fatalf("acceptance/start order=%#v", events[:2])
	}
}

func TestExpiredUnacceptedClaimIsDiscardedFromEncryptedJournal(t *testing.T) {
	configPath := privateAgentTestConfigPath(t, "agent-expired-claim.json")
	const deviceID = "11111111-1111-4111-8111-111111111111"
	const jobID = "22222222-2222-4222-8222-222222222222"
	const claimID = "33333333-3333-4333-8333-333333333333"
	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	client := &Client{
		cfg: Config{
			DeviceID: deviceID, DeviceToken: "agent-expired-token",
			PendingJob: &PendingJob{
				ID: jobID, ClaimID: claimID, Action: "unsupported.test", Attempt: 1, Phase: "received",
				Payload: map[string]any{"test_action": "must_not_start"},
			},
		},
		configPath: configPath,
		journal: journal,
		jobAcceptanceNATSOverride: func(context.Context, *Client, *PendingJob) error {
			return &NATSStatusError{StatusCode: 410, Code: "delivery_expired"}
		},
	}
	if err := client.persistConfig(); err != nil {
		t.Fatal(err)
	}
	if err := client.runClaimedJob(context.Background(), nil); err != nil {
		t.Fatalf("expired NATS claim was not retired: %v", err)
	}
	if client.cfg.PendingJob != nil {
		t.Fatalf("expired claim remains pending: %#v", client.cfg.PendingJob)
	}
	var stored PendingJob
	found, err := journal.GetJSON("pending_job", &stored)
	if err != nil || found {
		t.Fatalf("expired claim remains in journal: found=%t err=%v", found, err)
	}
}

func TestDiscardPendingJobAfterServerExpiryRequiresExactDeliveryExpiredResponse(t *testing.T) {
	configPath := privateAgentTestConfigPath(t, "agent-other-gone.json")
	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	pending := &PendingJob{
		ID: "44444444-4444-4444-8444-444444444444",
		ClaimID: "55555555-5555-4555-8555-555555555555",
		Phase: "received",
		Payload: map[string]any{"test_action": "retain"},
	}
	client := &Client{cfg: Config{PendingJob: pending}, configPath: configPath, journal: journal}
	if err := client.persistConfig(); err != nil {
		t.Fatal(err)
	}
	for _, cause := range []error{
		&NATSStatusError{StatusCode: 410, Code: "device_revoked"},
		&NATSStatusError{StatusCode: 409, Code: "delivery_expired"},
	} {
		discarded, err := client.discardPendingJobAfterServerExpiry(pending, cause)
		if err != nil {
			t.Fatal(err)
		}
		if discarded || client.cfg.PendingJob != pending {
			t.Fatalf("non-TTL response discarded work: discarded=%t pending=%#v", discarded, client.cfg.PendingJob)
		}
	}
}
