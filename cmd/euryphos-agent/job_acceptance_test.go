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

func acceptJobAcceptanceOverHTTPSForTest(ctx context.Context, client *Client, pending *PendingJob) error {
	path := "/api/v1/devices/" + client.cfg.DeviceID + "/jobs/" + pending.ID + "/accept"
	request := map[string]any{
		"claim_id": pending.ClaimID,
		"acceptance_id": pending.AcceptanceID,
		"accepted_at": pending.AcceptedAt,
	}
	var acknowledgement struct {
		Status string `json:"status"`
		AcceptanceID string `json:"acceptance_id"`
		AcceptedAt string `json:"accepted_at"`
	}
	if err := client.request(ctx, http.MethodPost, path, request, &acknowledgement, client.cfg.DeviceToken); err != nil {
		return err
	}
	if acknowledgement.AcceptanceID != pending.AcceptanceID || acknowledgement.AcceptedAt != pending.AcceptedAt {
		return errors.New("test HTTPS acceptance acknowledgement does not match persisted claim receipt")
	}
	if acknowledgement.Status != "accepted" && acknowledgement.Status != "already_recorded" {
		return fmt.Errorf("test HTTPS acceptance returned unsupported status %q", acknowledgement.Status)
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
	var firstJournal *Client

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/accept" {
			http.NotFound(w, r)
			return
		}
		var in struct {
			ClaimID string `json:"claim_id"`
			AcceptanceID string `json:"acceptance_id"`
			AcceptedAt string `json:"accepted_at"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("decode durable acceptance: %v", err)
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		if in.ClaimID != claimID || in.AcceptanceID == "" || in.AcceptedAt == "" {
			t.Errorf("durable acceptance identity = %#v", in)
		}
		requestCount++
		if requestCount == 1 {
			firstAcceptanceID, firstAcceptedAt = in.AcceptanceID, in.AcceptedAt
			var persisted PendingJob
			found, err := firstJournal.journal.GetJSON("pending_job", &persisted)
			if err != nil || !found {
				t.Errorf("acceptance was sent before encrypted journal write: found=%t err=%v", found, err)
			} else if persisted.AcceptanceID != in.AcceptanceID || persisted.AcceptedAt != in.AcceptedAt ||
				persisted.Phase != "received" || persisted.Payload["service_name"] != "sshd" {
				t.Errorf("encrypted pending job does not contain the exact acceptance before request: %#v", persisted)
			}
			http.Error(w, "simulated lost acknowledgement", http.StatusServiceUnavailable)
			return
		}
		if in.AcceptanceID != firstAcceptanceID || in.AcceptedAt != firstAcceptedAt {
			t.Errorf("retry changed acceptance identity: first=(%q,%q) retry=(%q,%q)",
				firstAcceptanceID, firstAcceptedAt, in.AcceptanceID, in.AcceptedAt)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "already_recorded", "acceptance_id": in.AcceptanceID, "accepted_at": in.AcceptedAt,
		})
	}))
	defer server.Close()

	journal, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	client := &Client{
		cfg: Config{
			ServerURL: server.URL,
			DeviceID: deviceID,
			DeviceToken: "agent-acceptance-token",
			PendingJob: &PendingJob{
				ID: jobID, ClaimID: claimID, Action: "service.control", Attempt: 1, Phase: "received",
				Payload: map[string]any{"service_name": "sshd", "operation": "restart"},
			},
		},
		http: server.Client(), configPath: configPath, journal: journal,
		jobAcceptanceNATSOverride: acceptJobAcceptanceOverHTTPSForTest,
		jobStartedNATSOverride: func(_ context.Context, _ *Client, _ *PendingJob) error {
			events = append(events, "result:started")
			return nil
		},
	}
	firstJournal = client
	if err := client.persistConfig(); err != nil { t.Fatalf("persist received claim: %v", err) }
	pending := client.cfg.PendingJob
	if err := client.acknowledgeDurableJobAcceptance(context.Background(), pending); err == nil {
		t.Fatal("first acceptance request should report the simulated lost response")
	}
	if pending.AcceptanceID == "" || pending.AcceptedAt == "" || pending.Phase != "received" {
		t.Fatalf("lost response discarded the durable acceptance identity: %#v", pending)
	}
	if err := journal.Close(); err != nil { t.Fatal(err) }

	// Simulate Agent process restart: recover the pending claim and its receipt
	// from the same encrypted SQLite journal, then retry the idempotent request.
	reopened, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	defer reopened.Close()
	restarted := &Client{
		cfg: Config{ServerURL: server.URL, DeviceID: deviceID, DeviceToken: "agent-acceptance-token"},
		http: server.Client(), configPath: configPath, journal: reopened,
		jobAcceptanceNATSOverride: acceptJobAcceptanceOverHTTPSForTest,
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

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/"+deviceID+"/heartbeat":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/devices/"+deviceID+"/force-cancellations":
			_, _ = w.Write([]byte(`{"items":[],"count":0}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/devices/"+deviceID+"/jobs/next":
			jobPolls++
			http.Error(w, "should not poll while a durable pending claim exists", http.StatusConflict)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/accept":
			var in map[string]any
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode durable acceptance: %v", err)
				http.Error(w, "invalid", http.StatusBadRequest)
				return
			}
			var persisted PendingJob
			found, err := journal.journal.GetJSON("pending_job", &persisted)
			if err != nil || !found || persisted.AcceptanceID != in["acceptance_id"] ||
				persisted.Payload["test_action"] != "unsupported" {
				t.Errorf("Agent did not persist exact claim before acceptance POST: found=%t err=%v pending=%#v", found, err, persisted)
			}
			events = append(events, "accepted")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "accepted", "acceptance_id": in["acceptance_id"], "accepted_at": in["accepted_at"],
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/result":
			var in map[string]any
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode job result: %v", err)
				http.Error(w, "invalid", http.StatusBadRequest)
				return
			}
			if in["status"] == "started" {
				t.Error("execution-start acknowledgement unexpectedly used HTTPS")
			}
			events = append(events, "result:"+in["status"].(string))
			_, _ = w.Write([]byte(`{"status":"recorded"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/progress":
			var progress agentNATSJobProgressMessage
			if err := json.NewDecoder(r.Body).Decode(&progress); err != nil {
				t.Errorf("decode job progress: %v", err)
				http.Error(w, "invalid progress", http.StatusBadRequest)
				return
			}
			if progress.JobID != jobID || progress.ClaimID != claimID || progress.DeviceID != deviceID || progress.Sequence == 0 {
				t.Errorf("invalid correlated job progress: %+v", progress)
				http.Error(w, "invalid progress identity", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status":"progress_recorded","sequence":progress.Sequence})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stateJournal, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	defer stateJournal.Close()
	client := &Client{
		cfg: Config{
			ServerURL: server.URL, DeviceID: deviceID, DeviceToken: "cycle-acceptance-token",
			IntervalSeconds: 30, InventoryIntervalSeconds: 900,
			PendingJob: &PendingJob{
				ID: jobID, ClaimID: claimID, Action: "unsupported.test", Attempt: 1,
				Phase: "received", Payload: map[string]any{"test_action": "unsupported"},
			},
		},
		http: server.Client(), configPath: configPath, journal: stateJournal,
		deviceHeartbeatNATSOverride: acceptTestDeviceHeartbeat,
		jobAcceptanceNATSOverride: acceptJobAcceptanceOverHTTPSForTest,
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
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/devices/"+deviceID+"/jobs/"+jobID+"/accept" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"error":"delivery_expired"}`))
	}))
	defer server.Close()

	journal, err := openAgentStateJournal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	client := &Client{
		cfg: Config{
			ServerURL: server.URL, DeviceID: deviceID, DeviceToken: "agent-expired-token",
			PendingJob: &PendingJob{
				ID: jobID, ClaimID: claimID, Action: "unsupported.test", Attempt: 1,
				Phase: "received", Payload: map[string]any{"test_action": "must_not_start"},
			},
		},
		http: server.Client(), configPath: configPath, journal: journal,
		jobAcceptanceNATSOverride: acceptJobAcceptanceOverHTTPSForTest,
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
