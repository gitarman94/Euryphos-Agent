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
	"strings"
	"sync/atomic"
	"testing"
	"time"
)
func acceptTestDeviceHeartbeat(context.Context, map[string]any) error { return nil }

func TestNormalizeJobTimeoutSeconds(t *testing.T) {
	cases := []struct {
		name string
		value int
		want int
	}{
		{name: "unset uses four hours", value: 0, want: 4 * 60 * 60},
		{name: "below minimum uses default", value: 59, want: 4 * 60 * 60},
		{name: "minimum is accepted", value: 60, want: 60},
		{name: "custom timeout is accepted", value: 900, want: 900},
		{name: "maximum is accepted", value: 24 * 60 * 60, want: 24 * 60 * 60},
		{name: "above maximum uses default", value: 24*60*60 + 1, want: 4 * 60 * 60},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeJobTimeoutSeconds(tc.value); got != tc.want {
				t.Fatalf("normalizeJobTimeoutSeconds(%d) = %d, want %d", tc.value, got, tc.want)
			}
		})
	}
}

func TestJobHeartbeatRenewsDeviceAndRunningClaim(t *testing.T) {
	var deviceHeartbeats int32
	var jobHeartbeats int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer device-test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/device-test/heartbeat":
			atomic.AddInt32(&deviceHeartbeats, 1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/device-test/jobs/job-running/result":
			var in struct {
				ClaimID string `json:"claim_id"`
				Status string `json:"status"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode running heartbeat: %v", err)
				http.Error(w, "invalid", http.StatusBadRequest)
				return
			}
			if in.ClaimID != "12345678-1234-4234-8234-123456789abc" || in.Status != "started" {
				t.Errorf("unexpected running heartbeat payload: %#v", in)
			}
			atomic.AddInt32(&jobHeartbeats, 1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"heartbeat_recorded"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := &Client{
		cfg: Config{ServerURL: server.URL, DeviceID: "device-test", DeviceToken: "device-test-token"},
		http: server.Client(),
		deviceHeartbeatNATSOverride: func(context.Context, map[string]any) error {
			atomic.AddInt32(&deviceHeartbeats, 1)
			return nil
		},
	}
	pending := &PendingJob{ID: "job-running", ClaimID: "12345678-1234-4234-8234-123456789abc"}
	stop := client.startJobHeartbeat(context.Background(), pending, 5*time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	stop()
	if got := atomic.LoadInt32(&deviceHeartbeats); got == 0 {
		t.Fatal("long-running job did not refresh the device heartbeat")
	}
	if got := atomic.LoadInt32(&jobHeartbeats); got == 0 {
		t.Fatal("long-running job did not renew its server-side running claim")
	}
}

func TestCycleResumesStartingJobWithoutExecutingAction(t *testing.T) {
	configPath:=filepath.Join(t.TempDir(),"agent.json")
	claimID:="12345678-1234-4234-8234-123456789abc"
	cfg:=Config{
		ServerURL:"http://127.0.0.1",DeviceID:"33333333-3333-4333-8333-333333333333",
		DeviceToken:"device-test-token",IntervalSeconds:30,InventoryIntervalSeconds:900,
		PendingJob:&PendingJob{ID:"22222222-2222-4222-8222-222222222222",ClaimID:claimID,Action:"service.control",Attempt:1,Phase:"starting"},
	}
	if err:=saveConfig(configPath,cfg);err!=nil{t.Fatalf("persist starting Job: %v",err)}
	var statuses []string
	httpRequests:=0
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		httpRequests++;http.Error(w,"Agent Job delivery must not use HTTPS",http.StatusForbidden)
	}));defer server.Close()
	cfg.ServerURL=server.URL
	client:=&Client{
		cfg:cfg,http:server.Client(),configPath:configPath,
		deviceHeartbeatNATSOverride:acceptTestDeviceHeartbeat,
		jobStartedNATSOverride:func(_ context.Context,_ *Client,_ *PendingJob)error{statuses=append(statuses,"started");return nil},
		jobResultNATSOverride:func(_ context.Context,_ *Client,p *PendingJob)error{
			statuses=append(statuses,p.Status)
			if p.Status!="failed"||p.ClaimID!=claimID{t.Fatalf("recovered terminal result=%+v",p)}
			return nil
		},
	}
	if err:=client.cycle(context.Background());err!=nil{t.Fatalf("recover Job from starting phase over NATS: %v",err)}
	if !reflect.DeepEqual(statuses,[]string{"started","failed"}){t.Fatalf("recovered statuses=%#v; want [started failed]",statuses)}
	if httpRequests!=0||client.cfg.PendingJob!=nil{t.Fatalf("HTTPS requests=%d pending=%+v",httpRequests,client.cfg.PendingJob)}
}

func TestCycleReportsInterruptedJobWithoutReexecuting(t *testing.T) {
	configPath:=filepath.Join(t.TempDir(),"agent.json")
	claimID:="12345678-1234-4234-8234-123456789abc"
	cfg:=Config{
		ServerURL:"http://127.0.0.1",DeviceID:"device-test",DeviceToken:"device-test-token",
		IntervalSeconds:30,InventoryIntervalSeconds:900,
		PendingJob:&PendingJob{ID:"job-interrupted",ClaimID:claimID,Action:"service.control",Attempt:1,Phase:"executing"},
	}
	if err:=saveConfig(configPath,cfg);err!=nil{t.Fatalf("persist simulated in-flight Job: %v",err)}
	httpRequests:=0
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		httpRequests++;http.Error(w,"Agent Job delivery must not use HTTPS",http.StatusForbidden)
	}));defer server.Close()
	cfg.ServerURL=server.URL
	resultCalls:=0
	client:=&Client{
		cfg:cfg,http:server.Client(),configPath:configPath,
		deviceHeartbeatNATSOverride:acceptTestDeviceHeartbeat,
		jobResultNATSOverride:func(_ context.Context,_ *Client,p *PendingJob)error{
			resultCalls++
			if p.ClaimID!=claimID||p.Status!="indeterminate"||p.Error!="agent_interrupted_outcome_unknown"||
				!strings.Contains(fmt.Sprint(p.Result["message"]),"not automatically repeated")||
				!strings.Contains(fmt.Sprint(p.Result["message"]),"indeterminate"){
				t.Fatalf("unexpected interrupted Job result: %+v",p)
			}
			return nil
		},
	}
	if err:=client.cycle(context.Background());err!=nil{t.Fatalf("report interrupted Job over NATS: %v",err)}
	if httpRequests!=0||resultCalls!=1||client.cfg.PendingJob!=nil{
		t.Fatalf("HTTPS requests=%d result calls=%d pending=%+v",httpRequests,resultCalls,client.cfg.PendingJob)
	}
	savedBytes,err:=os.ReadFile(configPath);if err!=nil{t.Fatal(err)}
	var saved Config;if err:=json.Unmarshal(savedBytes,&saved);err!=nil{t.Fatal(err)}
	if saved.PendingJob!=nil{t.Fatalf("NATS-acknowledged interrupted result remained in config: %+v",saved.PendingJob)}
}

func TestRunClaimedJobDeadlinePersistsIndeterminateOutcome(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "agent.json")
	claimID := "12345678-1234-4234-8234-123456789abc"
	pending := &PendingJob{
		ID: "22222222-2222-4222-8222-222222222222",
		ClaimID: claimID,
		Action: "inventory.refresh",
		Attempt: 1,
		Phase: "accepted",
		Payload: map[string]any{},
	}
	cfg := Config{
		ServerURL: "http://127.0.0.1",
		DeviceID: "11111111-1111-4111-8111-111111111111",
		DeviceToken: "11111111-1111-4111-8111-111111111111-token",
		IntervalSeconds: 30,
		InventoryIntervalSeconds: 900,
		PendingJob: pending,
	}
	if err := saveConfig(configPath, cfg); err != nil {
		t.Fatalf("persist accepted job: %v", err)
	}

	var inventoryReached atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer 11111111-1111-4111-8111-111111111111-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/11111111-1111-4111-8111-111111111111/jobs/22222222-2222-4222-8222-222222222222/result":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"recorded"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/devices/11111111-1111-4111-8111-111111111111/force-cancellations":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[],"count":0}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/11111111-1111-4111-8111-111111111111/jobs/22222222-2222-4222-8222-222222222222/progress":
			var event struct {
				Sequence uint64 `json:"sequence"`
			}
			if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
				t.Errorf("decode progress event: %v", err)
				http.Error(w, "invalid progress", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "progress_recorded", "sequence": event.Sequence})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/11111111-1111-4111-8111-111111111111/inventory":
			t.Error("inventory refresh unexpectedly used HTTPS")
			http.Error(w, "HTTPS inventory is disabled", http.StatusGone)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	cfg.ServerURL = server.URL
	client := &Client{
		cfg: cfg, http: server.Client(), configPath: configPath,
		deviceHeartbeatNATSOverride: acceptTestDeviceHeartbeat,
		jobStartedNATSOverride: func(context.Context, *Client, *PendingJob) error { return nil },
		inventoryNATSOverride: func(ctx context.Context, _ *Client, _ PendingInventoryUpload) error {
			inventoryReached.Store(true)
			<-ctx.Done()
			return ctx.Err()
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := client.runClaimedJob(ctx, pending.Payload)
	if err == nil {
		t.Fatal("deadline-expired execution should leave a persisted result awaiting delivery")
	}
	if !inventoryReached.Load() {
		t.Fatal("test did not reach an in-flight action request before the deadline")
	}
	savedBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read persisted Agent config: %v", err)
	}
	var saved Config
	if err := json.Unmarshal(savedBytes, &saved); err != nil {
		t.Fatalf("decode persisted Agent config: %v", err)
	}
	if saved.PendingJob == nil || saved.PendingJob.Phase != "reporting" ||
		saved.PendingJob.Status != "indeterminate" ||
		saved.PendingJob.Error != "agent_interrupted_outcome_unknown" {
		t.Fatalf("deadline outcome was not durably recorded as indeterminate: %#v", saved.PendingJob)
	}
	details := saved.PendingJob.Result
	if !strings.Contains(fmt.Sprint(details["message"]), "indeterminate") ||
		!strings.Contains(fmt.Sprint(details["message"]), "not automatically repeated") {
		t.Fatalf("deadline result does not explain uncertainty and non-replay: %#v", details)
	}
}

func TestCycleRetriesPersistedResultWithoutReexecuting(t *testing.T) {
	configPath:=filepath.Join(t.TempDir(),"agent.json")
	claimID:="12345678-1234-4234-8234-123456789abc"
	cfg:=Config{
		ServerURL:"http://127.0.0.1",DeviceID:"device-test",DeviceToken:"device-test-token",
		IntervalSeconds:30,InventoryIntervalSeconds:900,
		PendingJob:&PendingJob{
			ID:"job-report-retry",ClaimID:claimID,Action:"service.control",Attempt:2,
			Phase:"reporting",Status:"indeterminate",
			Result:map[string]any{"message":"action may have completed before Agent restart"},
			Error:"agent_interrupted_outcome_unknown",
		},
	}
	if err:=saveConfig(configPath,cfg);err!=nil{t.Fatalf("persist result awaiting ACK: %v",err)}
	httpRequests,jobPolls,resultCalls:=0,0,0
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		httpRequests++;http.Error(w,"Agent Job delivery must not use HTTPS",http.StatusForbidden)
	}));defer server.Close()
	cfg.ServerURL=server.URL
	makeClient:=func(config Config)*Client{
		return &Client{
			cfg:config,http:server.Client(),configPath:configPath,
			deviceHeartbeatNATSOverride:acceptTestDeviceHeartbeat,
			jobResultNATSOverride:func(_ context.Context,_ *Client,p *PendingJob)error{
				resultCalls++
				if p.ClaimID!=claimID||p.Status!="indeterminate"||p.Error!="agent_interrupted_outcome_unknown"||
					p.Result["message"]!="action may have completed before Agent restart"{t.Fatalf("retry changed saved outcome: %+v",p)}
				if resultCalls==1{return errors.New("simulated NATS result acknowledgement loss")}
				return nil
			},
		}
	}
	client:=makeClient(cfg)
	if err:=client.cycle(context.Background());err==nil||!strings.Contains(err.Error(),"remains journaled for NATS retry"){
		t.Fatalf("first NATS result attempt=%v; want retained error",err)
	}
	if client.cfg.PendingJob==nil||client.cfg.PendingJob.NATSResultMessageID==""{t.Fatal("failed NATS attempt lost the stable result journal")}
	persistedBytes,err:=os.ReadFile(configPath);if err!=nil{t.Fatal(err)}
	var restartedConfig Config;if err:=json.Unmarshal(persistedBytes,&restartedConfig);err!=nil{t.Fatal(err)}
	firstID:=restartedConfig.PendingJob.NATSResultMessageID
	if firstID==""{t.Fatal("result message ID was not persisted before NATS publish")}
	client=makeClient(restartedConfig)
	// Keep the new ID for comparison while simulating a separate process.
	client.jobResultNATSOverride=func(_ context.Context,_ *Client,p *PendingJob)error{
		resultCalls++
		if p.NATSResultMessageID!=firstID{t.Fatalf("result ID changed on restart: first=%q retry=%q",firstID,p.NATSResultMessageID)}
		return nil
	}
	if err:=client.cycle(context.Background());err!=nil{t.Fatalf("retry persisted NATS result after restart: %v",err)}
	if httpRequests!=0||jobPolls!=0||resultCalls!=2{t.Fatalf("HTTPS=%d polls=%d resultCalls=%d",httpRequests,jobPolls,resultCalls)}
	if client.cfg.PendingJob!=nil{t.Fatalf("NATS-acknowledged result was not retired: %+v",client.cfg.PendingJob)}
}

func TestPendingJobJournalRetiresOnlyAfterExplicitServerResolution(t *testing.T) {
	pending := &PendingJob{ID:"job-a", ClaimID:"12345678-1234-4234-8234-123456789abc", Phase:"reporting"}
	client := &Client{cfg:Config{ServerURL:"http://127.0.0.1", DeviceID:"device-test", DeviceToken:"device-test-token", PendingJob:pending}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet { http.Error(w, "unexpected", http.StatusMethodNotAllowed); return }
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"journal_action":"retire"}`))
	}))
	defer server.Close()
	client.cfg.ServerURL = server.URL
	client.http = server.Client()
	retired, err := client.retirePendingJobAfterServerResolution(context.Background(), pending)
	if err != nil { t.Fatal(err) }
	if !retired || client.cfg.PendingJob != nil { t.Fatalf("expected server-authorized retirement; retired=%v pending=%#v", retired, client.cfg.PendingJob) }
}

func TestPendingJobJournalIsPreservedWithoutServerResolution(t *testing.T) {
	pending := &PendingJob{ID:"job-b", ClaimID:"12345678-1234-4234-8234-123456789abc", Phase:"executing"}
	client := &Client{cfg:Config{ServerURL:"http://127.0.0.1", DeviceID:"device-test", DeviceToken:"device-test-token", PendingJob:pending}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"journal_action":"retain"}`))
	}))
	defer server.Close()
	client.cfg.ServerURL = server.URL
	client.http = server.Client()
	retired, err := client.retirePendingJobAfterServerResolution(context.Background(), pending)
	if err != nil { t.Fatal(err) }
	if retired || client.cfg.PendingJob == nil { t.Fatal("uncertain journal was retired without server authorization") }
}

func TestReportPendingJobNATSConflictDoesNotUseHTTPSClaimResolution(t *testing.T) {
	pending:=&PendingJob{ID:"22222222-2222-4222-8222-222222222222",ClaimID:"12345678-1234-4234-8234-123456789abc",Phase:"reporting",Status:"failed"}
	httpRequests,resultCalls:=0,0
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		httpRequests++;http.Error(w,"Agent claim resolution must not use HTTPS",http.StatusForbidden)
	}));defer server.Close()
	client:=&Client{
		cfg:Config{ServerURL:server.URL,DeviceID:"33333333-3333-4333-8333-333333333333",DeviceToken:"device-test-token",PendingJob:pending},
		http:server.Client(),
		jobResultNATSOverride:func(_ context.Context,_ *Client,_ *PendingJob)error{
			resultCalls++
			return &HTTPStatusError{StatusCode:http.StatusConflict,Path:"NATS job result"}
		},
	}
	err:=client.reportPendingJob(context.Background())
	if err==nil||!strings.Contains(err.Error(),"remains journaled for NATS retry"){t.Fatalf("NATS conflict result=%v; want durable retry error",err)}
	if httpRequests!=0||resultCalls!=1{t.Fatalf("HTTPS requests=%d NATS result calls=%d",httpRequests,resultCalls)}
	if client.cfg.PendingJob!=pending||pending.NATSResultMessageID==""{
		t.Fatalf("NATS conflict retired or lost pending result: %+v",client.cfg.PendingJob)
	}
}

func TestReceiveLeaseRetirementRequiresUnstartedPhase(t *testing.T) {
	for _,phase:=range []string{"received","starting","executing","reporting"} {
		t.Run(phase,func(t *testing.T){
			pending:=&PendingJob{ID:"job-lease",ClaimID:"12345678-1234-4234-8234-123456789abc",Phase:phase}
			client:=&Client{cfg:Config{ServerURL:"http://127.0.0.1",DeviceID:"device-test",DeviceToken:"device-test-token",PendingJob:pending}}
			server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
				w.Header().Set("Content-Type","application/json")
				_,_=w.Write([]byte(`{"journal_action":"retire_if_not_started"}`))
			}))
			defer server.Close()
			client.cfg.ServerURL=server.URL;client.http=server.Client()
			retired,err:=client.retirePendingJobAfterServerResolution(context.Background(),pending)
			if err!=nil {t.Fatal(err)}
			want:=phase=="received" || phase=="starting"
			if retired!=want {t.Fatalf("retired=%v want %v for phase %s",retired,want,phase)}
		})
	}
}

func TestServiceControlFailureIsReportedOverNATS(t *testing.T) {
	var result *PendingJob
	httpRequests:=0
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		httpRequests++;http.Error(w,"Agent Job result must not use HTTPS",http.StatusForbidden)
	}));defer server.Close()
	client:=&Client{
		cfg:Config{ServerURL:server.URL,DeviceID:"device-test",DeviceToken:"device-test-token"},
		http:server.Client(),
		jobResultNATSOverride:func(_ context.Context,_ *Client,p *PendingJob)error{
			copy:=*p;result=&copy;return nil
		},
	}
	if err:=client.execute(context.Background(),"job-service","12345678-1234-4234-8234-123456789abc","service.control",map[string]any{
		"service_name":"../invalid","operation":"start",
	});err!=nil{t.Fatalf("report rejected service control Job over NATS: %v",err)}
	if result==nil||result.Status!="failed"||result.Error!="service_control_failed"||
		result.ClaimID!="12345678-1234-4234-8234-123456789abc"{
		t.Fatalf("unsafe service request was not reported as a typed NATS failure: %+v",result)
	}
	if httpRequests!=0||client.cfg.PendingJob!=nil{t.Fatalf("HTTPS requests=%d pending=%+v",httpRequests,client.cfg.PendingJob)}
}

func TestInventoryRefreshJobUploadsAllCategoriesBeforeSuccess(t *testing.T) {
	categories := []string{}
	reportedStatus := ""
	reportedStarted := false
	reportedBeforeUpload := false
	configPath := filepath.Join(t.TempDir(), "agent.json")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer 33333333-3333-4333-8333-333333333333-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/33333333-3333-4333-8333-333333333333/heartbeat":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/devices/33333333-3333-4333-8333-333333333333/jobs/next":
			t.Error("job claim acquisition unexpectedly used HTTPS")
			http.Error(w, "HTTPS job polling is disabled", http.StatusGone)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/33333333-3333-4333-8333-333333333333/jobs/22222222-2222-4222-8222-222222222222/accept":
			var in struct {
				ClaimID string `json:"claim_id"`
				AcceptanceID string `json:"acceptance_id"`
				AcceptedAt string `json:"accepted_at"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode durable acceptance: %v", err)
				http.Error(w, "invalid acceptance", http.StatusBadRequest)
				return
			}
			if in.ClaimID != "12345678-1234-4234-8234-123456789abc" || in.AcceptanceID == "" || in.AcceptedAt == "" {
				t.Errorf("invalid durable acceptance: %#v", in)
			}
			configBytes, err := os.ReadFile(configPath)
			if err != nil {
				t.Errorf("Agent acceptance was not persisted before Server request: %v", err)
			} else {
				var saved Config
				if err := json.Unmarshal(configBytes, &saved); err != nil {
					t.Errorf("decode durable acceptance journal: %v", err)
				} else if saved.PendingJob == nil || saved.PendingJob.Phase != "received" ||
					saved.PendingJob.AcceptanceID != in.AcceptanceID || saved.PendingJob.AcceptedAt != in.AcceptedAt {
					t.Errorf("Agent did not persist exact acceptance before sending it: %#v", saved.PendingJob)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "accepted", "acceptance_id": in.AcceptanceID, "accepted_at": in.AcceptedAt,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/33333333-3333-4333-8333-333333333333/inventory":
			t.Error("inventory upload unexpectedly used HTTPS")
			http.Error(w, "HTTPS inventory is disabled", http.StatusGone)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/33333333-3333-4333-8333-333333333333/jobs/22222222-2222-4222-8222-222222222222/progress":
			var in agentNATSJobProgressMessage
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode progress request: %v", err)
				http.Error(w, "invalid progress", http.StatusBadRequest)
				return
			}
			if in.JobID != "22222222-2222-4222-8222-222222222222" ||
				in.ClaimID != "12345678-1234-4234-8234-123456789abc" ||
				in.DeviceID != "33333333-3333-4333-8333-333333333333" ||
				in.Sequence == 0 || !validAgentNATSJobProgressStage(in.Stage) {
				t.Errorf("invalid job progress identity or sequence: %+v", in)
				http.Error(w, "invalid progress identity", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status":"progress_recorded","sequence":in.Sequence})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/33333333-3333-4333-8333-333333333333/jobs/22222222-2222-4222-8222-222222222222/result":
			var in struct {
				ClaimID string `json:"claim_id"`
				Status string `json:"status"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode job result: %v", err)
				http.Error(w, "invalid result", http.StatusBadRequest)
				return
			}
			if in.ClaimID != "12345678-1234-4234-8234-123456789abc" {
				t.Errorf("agent result claim ID = %q, want the claim returned by the server", in.ClaimID)
			}
			if in.Status == "started" {
				t.Error("execution-start acknowledgement unexpectedly used HTTPS")
			}
			if !reportedStarted {
				t.Errorf("terminal result arrived before NATS start acknowledgement")
			}
			if len(categories) != 5 {
				reportedBeforeUpload = true
			}
			reportedStatus = in.Status
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"recorded"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := &Client{
		cfg: Config{
			ServerURL: server.URL,
			DeviceID: "33333333-3333-4333-8333-333333333333",
			DeviceToken: "33333333-3333-4333-8333-333333333333-token",
			IntervalSeconds: 30,
			InventoryIntervalSeconds: 900,
		},
		http: server.Client(),
		configPath: configPath,
		deviceHeartbeatNATSOverride: acceptTestDeviceHeartbeat,
		jobAcceptanceNATSOverride: acceptJobAcceptanceOverHTTPSForTest,
		jobClaimNATSOverride: func(_ context.Context, _ *Client) (*PendingJob, error) {
			return &PendingJob{
				ID: "22222222-2222-4222-8222-222222222222",
				ClaimID: "12345678-1234-4234-8234-123456789abc",
				Action: "inventory.refresh",
				Attempt: 1,
				Payload: map[string]any{},
				Phase: "received",
			}, nil
		},
		inventoryNATSOverride: func(_ context.Context, _ *Client, pending PendingInventoryUpload) error {
			if pending.MessageID == "" || pending.DeviceID != "33333333-3333-4333-8333-333333333333" ||
				!json.Valid(pending.Payload) || len(pending.Payload) == 0 {
				t.Errorf("invalid pending inventory NATS upload: %+v", pending)
			}
			if !reportedStarted {
				t.Error("inventory upload began before NATS Job-start acknowledgement")
			}
			if len(categories) == 0 {
				configBytes, err := os.ReadFile(configPath)
				if err != nil {
					t.Errorf("job journal was not persisted before inventory execution: %v", err)
				} else {
					var saved Config
					if err := json.Unmarshal(configBytes, &saved); err != nil {
						t.Errorf("decode persisted job journal: %v", err)
					} else if saved.PendingJob == nil || saved.PendingJob.Phase != "executing" ||
						saved.PendingJob.ClaimID != "12345678-1234-4234-8234-123456789abc" {
						t.Errorf("job was not durably marked executing before inventory upload: %#v", saved.PendingJob)
					}
				}
			}
			categories = append(categories, pending.Category)
			return nil
		},
		jobStartedNATSOverride: func(_ context.Context, _ *Client, pending *PendingJob) error {
			if pending == nil || pending.NATSStartMessageID == "" {
				t.Errorf("NATS start acknowledgement did not have a persisted message ID: %#v", pending)
			}
			if len(categories) != 0 {
				t.Errorf("job start was acknowledged after inventory upload began")
			}
			configBytes, err := os.ReadFile(configPath)
			if err != nil {
				t.Errorf("job start was not persisted before NATS acknowledgement: %v", err)
			} else {
				var saved Config
				if err := json.Unmarshal(configBytes, &saved); err != nil {
					t.Errorf("decode starting journal: %v", err)
				} else if saved.PendingJob == nil || saved.PendingJob.Phase != "starting" ||
					saved.PendingJob.NATSStartMessageID == "" {
					t.Errorf("expected starting phase and persisted NATS start ID before acknowledgement, got %#v", saved.PendingJob)
				}
			}
			reportedStarted = true
			return nil
		},
	}

	if err := client.cycle(context.Background()); err != nil {
		t.Fatalf("run inventory refresh cycle: %v", err)
	}
	if !reportedStarted {
		t.Fatal("agent did not acknowledge job start before execution")
	}
	if reportedBeforeUpload {
		t.Fatal("agent reported the refresh job before uploading all inventory categories")
	}
	if reportedStatus != "succeeded" {
		t.Fatalf("refresh job result status = %q, want succeeded", reportedStatus)
	}
	want := []string{"system", "network", "storage", "services", "software"}
	if !reflect.DeepEqual(categories, want) {
		t.Fatalf("inventory categories = %#v, want %#v", categories, want)
	}
	if client.nextInventoryAt.IsZero() || !time.Now().Before(client.nextInventoryAt) {
		t.Fatalf("successful inventory refresh did not schedule the next full inventory: %v", client.nextInventoryAt)
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read cleared job journal: %v", err)
	}
	var saved Config
	if err := json.Unmarshal(configBytes, &saved); err != nil {
		t.Fatalf("decode cleared job journal: %v", err)
	}
	if saved.PendingJob != nil {
		t.Fatalf("completed job journal was not cleared: %#v", saved.PendingJob)
	}
}
