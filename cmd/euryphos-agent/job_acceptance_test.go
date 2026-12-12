package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func acceptJobAcceptanceOverNATSForTest(_ context.Context, client *Client, pending *PendingJob) error {
	if client == nil || client.journal == nil || pending == nil {
		return errors.New("NATS acceptance test requires a persisted pending job")
	}
	var persisted PendingJob
	found, err := client.journal.GetJSON("pending_job", &persisted)
	if err != nil || !found {
		return fmt.Errorf("pending job was not durably stored before NATS acceptance: found=%t err=%v", found, err)
	}
	if persisted.ID != pending.ID || persisted.ClaimID != pending.ClaimID ||
		persisted.AcceptanceID != pending.AcceptanceID || persisted.AcceptedAt != pending.AcceptedAt {
		return errors.New("NATS acceptance did not match the exact persisted claim receipt")
	}
	return nil
}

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
	var requestCount int
	accept := func(ctx context.Context, client *Client, pending *PendingJob) error {
		requestCount++
		if err := acceptJobAcceptanceOverNATSForTest(ctx, client, pending); err != nil {
			return err
		}
		if requestCount == 1 {
			firstAcceptanceID, firstAcceptedAt = pending.AcceptanceID, pending.AcceptedAt
			return errors.New("simulated lost NATS acceptance acknowledgement")
		}
		if pending.AcceptanceID != firstAcceptanceID || pending.AcceptedAt != firstAcceptedAt {
			return errors.New("NATS retry changed the durable acceptance receipt")
		}
		return nil
	}

	journal, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	client := &Client{
		cfg: Config{
			DeviceID: deviceID,
			DeviceToken: "agent-acceptance-token",
			PendingJob: &PendingJob{
				ID: jobID, ClaimID: claimID, Action: "service.control", Attempt: 1, Phase: "received",
				Payload: map[string]any{"service_name": "sshd", "operation": "restart"},
			},
		},
		configPath: configPath, journal: journal,
		jobAcceptanceNATSOverride: accept,
	}
	firstJournal = client
	if err := client.persistConfig(); err != nil { t.Fatalf("persist received claim: %v", err) }
	pending := client.cfg.PendingJob
	if err := client.acknowledgeDurableJobAcceptance(context.Background(), pending); err == nil {
		t.Fatal("first NATS acceptance attempt should report the simulated lost acknowledgement")
	}
	if pending.AcceptanceID == "" || pending.AcceptedAt == "" || pending.Phase != "received" {
		t.Fatalf("lost response discarded the durable acceptance identity: %#v", pending)
	}
	if err := journal.Close(); err != nil { t.Fatal(err) }

	// Simulate Agent process restart: recover the pending claim and its receipt
	// from the same encrypted SQLite journal, then retry the idempotent NATS acknowledgement.
	reopened, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	defer reopened.Close()
	restarted := &Client{
		cfg: Config{DeviceID: deviceID, DeviceToken: "agent-acceptance-token"},
		configPath: configPath, journal: reopened,
		jobAcceptanceNATSOverride: accept,
	}
	if err := loadPendingJobFromJournal(restarted); err != nil { t.Fatalf("recover encrypted pending job: %v", err) }
	if restarted.cfg.PendingJob == nil { t.Fatal("restart lost the pending job") }
	if err := restarted.acknowledgeDurableJobAcceptance(context.Background(), restarted.cfg.PendingJob); err != nil {
		t.Fatalf("retry durable acceptance after restart: %v", err)
	}
	if requestCount != 2 || restarted.cfg.PendingJob.Phase != "accepted" ||
		restarted.cfg.PendingJob.AcceptanceID != firstAcceptanceID || restarted.cfg.PendingJob.AcceptedAt != firstAcceptedAt {
		t.Fatalf("acceptance retry state incorrect: calls=%d pending=%#v", requestCount, restarted.cfg.PendingJob)
	}
}

func TestCycleAcceptsPersistedClaimBeforeStartAndNeverRepolls(t *testing.T) {
	configPath := privateAgentTestConfigPath(t, "agent-cycle-acceptance.json")
	const deviceID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	const jobID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	const claimID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
	var events []string
	var jobPolls int
	var journal *Client


	stateJournal, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	defer stateJournal.Close()
	client := &Client{
		cfg: Config{
			DeviceID: deviceID, DeviceToken: "cycle-acceptance-token",
			IntervalSeconds: 30, InventoryIntervalSeconds: 900,
			PendingJob: &PendingJob{
				ID: jobID, ClaimID: claimID, Action: "unsupported.test", Attempt: 1,
				Phase: "received", Payload: map[string]any{"test_action": "unsupported"},
			},
		},
		configPath: configPath, journal: stateJournal,
		deviceHeartbeatNATSOverride: acceptTestDeviceHeartbeat,
		jobAcceptanceNATSOverride: acceptJobAcceptanceOverNATSForTest,
		jobClaimNATSOverride: func(context.Context, *Client) (*PendingJob, error) {
			jobPolls++
			return nil, nil
		},
		jobStartedNATSOverride: func(_ context.Context, _ *Client, _ *PendingJob) error {
			events = append(events, "result:started")
			return nil
		},
		jobProgressNATSOverride: func(_ context.Context, _ *Client, pending *PendingJob, progress PendingJobProgress) error {
			if pending.ID != jobID || pending.ClaimID != claimID || progress.MessageID == "" || progress.Sequence == 0 {
				t.Errorf("invalid NATS progress for accepted Job: pending=%+v progress=%+v", pending, progress)
			}
			return nil
		},
		jobResultNATSOverride: func(_ context.Context, _ *Client, pending *PendingJob) error {
			if pending.ID != jobID || pending.ClaimID != claimID || pending.Status != "failed" {
				t.Errorf("invalid terminal NATS result for accepted Job: %+v", pending)
			}
			events = append(events, "result:"+pending.Status)
			return nil
		},
	}
	journal = client
	if err := client.persistConfig(); err != nil { t.Fatal(err) }
	if err := client.cycle(context.Background()); err != nil {
		t.Fatalf("run cycle with pending received job: %v", err)
	}
	if jobPolls != 0 {
		t.Fatalf("Agent polled for new work %d times before resolving pending claim", jobPolls)
	}
	if len(events) < 3 || events[0] != "accepted" || events[1] != "result:started" || events[len(events)-1] != "result:failed" {
		t.Fatalf("durable acceptance did not precede start and terminal result: %#v", events)
	}
	if client.cfg.PendingJob != nil {
		t.Fatalf("completed pending claim was not retired: %#v", client.cfg.PendingJob)
	}
	var cleared PendingJob
	found, err := stateJournal.GetJSON("pending_job", &cleared)
	if err != nil || found {
		t.Fatalf("completed encrypted pending claim remains: found=%t err=%v", found, err)
	}
	if !reflect.DeepEqual(events[:2], []string{"accepted", "result:started"}) {
		t.Fatalf("acceptance/start ordering = %#v", events[:2])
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
				ID: jobID, ClaimID: claimID, Action: "unsupported.test", Attempt: 1,
				Phase: "received", Payload: map[string]any{"test_action": "must_not_start"},
			},
		},
		configPath: configPath, journal: journal,
		jobAcceptanceNATSOverride: func(context.Context, *Client, *PendingJob) error { return &HTTPStatusError{StatusCode: http.StatusGone, Path: "NATS", Code: "delivery_expired"} },
	}
	if err := client.persistConfig(); err != nil {
		t.Fatalf("persist received claim before TTL response: %v", err)
	}
	if err := client.runClaimedJob(context.Background(), nil); err != nil {
		t.Fatalf("Server-expired unaccepted claim should be retired cleanly: %v", err)
	}
	if client.cfg.PendingJob != nil {
		t.Fatalf("Server-expired claim remains pending: %#v", client.cfg.PendingJob)
	}
	var persisted PendingJob
	found, err := journal.GetJSON("pending_job", &persisted)
	if err != nil || found {
		t.Fatalf("Server-expired claim remains in encrypted journal: found=%t err=%v", found, err)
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
		Phase: "received", Payload: map[string]any{"test_action": "retain"},
	}
	client := &Client{cfg: Config{PendingJob: pending}, configPath: configPath, journal: journal}
	if err := client.persistConfig(); err != nil {
		t.Fatal(err)
	}
	for _, cause := range []error{
		&HTTPStatusError{StatusCode: http.StatusGone, Code: "device_revoked"},
		&HTTPStatusError{StatusCode: http.StatusConflict, Code: "delivery_expired"},
	} {
		discarded, err := client.discardPendingJobAfterServerExpiry(pending, cause)
		if err != nil {
			t.Fatal(err)
		}
		if discarded || client.cfg.PendingJob != pending {
			t.Fatalf("non-TTL response incorrectly discarded pending work: discarded=%t pending=%#v", discarded, client.cfg.PendingJob)
		}
	}
}
