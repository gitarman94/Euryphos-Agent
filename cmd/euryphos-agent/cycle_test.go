package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

func TestServiceControlFailureIsReportedToServer(t *testing.T) {
	var result map[string]any
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.Method!=http.MethodPost || r.URL.Path!="/api/v1/devices/device-test/jobs/job-service/result" {
			http.NotFound(w,r);return
		}
		if r.Header.Get("Authorization")!="Bearer device-test-token" {
			http.Error(w,"unauthorized",http.StatusUnauthorized);return
		}
		if err:=json.NewDecoder(r.Body).Decode(&result);err!=nil {
			t.Errorf("decode job result: %v",err)
			http.Error(w,"invalid",http.StatusBadRequest);return
		}
		w.Header().Set("Content-Type","application/json")
		_,_=w.Write([]byte(`{"status":"recorded"}`))
	}))
	defer server.Close()
	client:=&Client{
		cfg:Config{ServerURL:server.URL,DeviceID:"device-test",DeviceToken:"device-test-token"},
		http:server.Client(),
	}
	if err:=client.execute(context.Background(),"job-service","12345678-1234-4234-8234-123456789abc","service.control",map[string]any{
		"service_name":"../invalid","operation":"start",
	});err!=nil { t.Fatalf("report rejected service control job: %v",err) }
	if result["status"]!="failed" || result["error"]!="service_control_failed" || result["claim_id"]!="12345678-1234-4234-8234-123456789abc" {
		t.Fatalf("unsafe service request was not reported as a typed failure: %#v",result)
	}
}

func TestInventoryRefreshJobUploadsAllCategoriesBeforeSuccess(t *testing.T) {
	categories := []string{}
	reportedStatus := ""
	reportedBeforeUpload := false

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer device-test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/device-test/heartbeat":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/devices/device-test/jobs/next":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"job":{"id":"job-test","action":"inventory.refresh","claim_id":"12345678-1234-4234-8234-123456789abc","attempt":1,"payload":{}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/device-test/inventory":
			var in struct {
				Category string          `json:"category"`
				Payload  json.RawMessage `json:"payload"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode inventory request: %v", err)
				http.Error(w, "invalid inventory", http.StatusBadRequest)
				return
			}
			if len(in.Payload) == 0 || string(in.Payload) == "null" {
				t.Errorf("inventory category %q had no payload", in.Category)
			}
			categories = append(categories, in.Category)
			w.WriteHeader(http.StatusAccepted)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/devices/device-test/jobs/job-test/result":
			if len(categories) != 5 {
				reportedBeforeUpload = true
			}
			var in struct {
				ClaimID string `json:"claim_id"`
				Status string `json:"status"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode job result: %v", err)
				http.Error(w, "invalid result", http.StatusBadRequest)
				return
			}
			reportedStatus = in.Status
			if in.ClaimID != "12345678-1234-4234-8234-123456789abc" {
				t.Errorf("agent result claim ID = %q, want the claim returned by the server", in.ClaimID)
			}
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
			DeviceID: "device-test",
			DeviceToken: "device-test-token",
			IntervalSeconds: 30,
			InventoryIntervalSeconds: 900,
		},
		http: server.Client(),
	}

	if err := client.cycle(context.Background()); err != nil {
		t.Fatalf("run inventory refresh cycle: %v", err)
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
	if client.lastInventoryAt.IsZero() || time.Since(client.lastInventoryAt) > time.Minute {
		t.Fatalf("inventory upload timestamp was not updated: %v", client.lastInventoryAt)
	}
}
