package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func privateAgentStateTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil { t.Fatal(err) }
	return dir
}

func TestLegacyPendingJobMigratesToEncryptedSQLiteAndSurvivesRestart(t *testing.T) {
	dir := privateAgentStateTestDir(t)
	configPath := filepath.Join(dir, "agent.json")
	legacy := Config{
		ServerURL: "https://server.example",
		DeviceID: "device-123",
		DeviceToken: "device-token-secret",
		PendingJob: &PendingJob{
			ID: "private-job-id",
			ClaimID: "private-claim-id",
			Action: "service.control",
			Attempt: 2,
			Phase: "received",
			Result: map[string]any{"private_output": "sensitive-command-output"},
		},
	}
	if err := saveConfig(configPath, legacy); err != nil { t.Fatal(err) }
	journal, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	client := &Client{cfg: legacy, configPath: configPath, journal: journal}
	if err := loadPendingJobFromJournal(client); err != nil { t.Fatal(err) }
	if client.cfg.PendingJob == nil || client.cfg.PendingJob.ID != legacy.PendingJob.ID {
		t.Fatalf("legacy pending job was not restored in memory: %#v", client.cfg.PendingJob)
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil { t.Fatal(err) }
	if strings.Contains(string(configBytes), "pending_job") || strings.Contains(string(configBytes), "private-job-id") {
		t.Fatalf("legacy pending job remains in plaintext JSON config: %s", configBytes)
	}
	databasePath, keyPath, err := agentStatePaths(configPath)
	if err != nil { t.Fatal(err) }
	if runtime.GOOS != "windows" {
		keyInfo, err := os.Stat(keyPath)
		if err != nil { t.Fatal(err) }
		if keyInfo.Mode().Perm() != 0600 { t.Fatalf("state key permissions = %o, want 600", keyInfo.Mode().Perm()) }
	}
	if err := journal.Close(); err != nil { t.Fatal(err) }
	rawDB, err := os.ReadFile(databasePath)
	if err != nil { t.Fatal(err) }
	for _, secret := range []string{"private-job-id", "private-claim-id", "sensitive-command-output"} {
		if strings.Contains(string(rawDB), secret) {
			t.Fatalf("SQLite journal contains plaintext secret %q", secret)
		}
	}

	var persistedConfig Config
	if err := json.Unmarshal(configBytes, &persistedConfig); err != nil { t.Fatal(err) }
	if persistedConfig.PendingJob != nil { t.Fatal("migrated JSON configuration still contains pending job") }

	reopened, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	defer reopened.Close()
	restarted := &Client{cfg: persistedConfig, configPath: configPath, journal: reopened}
	if err := loadPendingJobFromJournal(restarted); err != nil { t.Fatal(err) }
	if restarted.cfg.PendingJob == nil || restarted.cfg.PendingJob.ClaimID != legacy.PendingJob.ClaimID {
		t.Fatalf("encrypted pending job was not recovered after restart: %#v", restarted.cfg.PendingJob)
	}
}

func TestPersistConfigStoresAndRetiresPendingJobInSQLite(t *testing.T) {
	configPath := filepath.Join(privateAgentStateTestDir(t), "agent.json")
	if err := saveConfig(configPath, Config{ServerURL: "https://server.example", DeviceID: "device-123", DeviceToken: "token"}); err != nil {
		t.Fatal(err)
	}
	journal, err := openAgentStateJournal(configPath)
	if err != nil { t.Fatal(err) }
	defer journal.Close()
	client := &Client{
		cfg: Config{ServerURL: "https://server.example", DeviceID: "device-123", DeviceToken: "token"},
		configPath: configPath,
		journal: journal,
	}
	client.cfg.PendingJob = &PendingJob{ID: "job-2", ClaimID: "claim-2", Action: "inventory.refresh", Phase: "received"}
	if err := client.persistConfig(); err != nil { t.Fatal(err) }
	var stored PendingJob
	found, err := journal.GetJSON("pending_job", &stored)
	if err != nil || !found || stored.ID != "job-2" {
		t.Fatalf("pending job was not persisted to SQLite: found=%v stored=%#v err=%v", found, stored, err)
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil { t.Fatal(err) }
	if strings.Contains(string(configBytes), "pending_job") || strings.Contains(string(configBytes), "job-2") {
		t.Fatalf("pending job was written to JSON config: %s", configBytes)
	}

	client.cfg.PendingJob = nil
	if err := client.persistConfig(); err != nil { t.Fatal(err) }
	found, err = journal.GetJSON("pending_job", &stored)
	if err != nil { t.Fatal(err) }
	if found { t.Fatal("retired pending job remains in encrypted SQLite") }
}

func TestAgentStateDatabaseWithoutKeyFailsClosed(t *testing.T) {
	configPath := filepath.Join(privateAgentStateTestDir(t), "agent.json")
	databasePath, keyPath, err := agentStatePaths(configPath)
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("existing database")
	if err := os.WriteFile(databasePath, original, 0600); err != nil {
		t.Fatal(err)
	}
	expected := "encryption key is missing"
	if runtime.GOOS == "windows" {
		expected = "DPAPI key is missing"
	}
	journal, err := openAgentStateJournal(configPath)
	if journal != nil {
		_ = journal.Close()
		t.Fatal("missing state key returned a journal")
	}
	if err == nil || !strings.Contains(err.Error(), expected) || !strings.Contains(err.Error(), "refusing to replace the key") {
		t.Fatalf("missing state key did not fail closed: %v", err)
	}
	if _, err := os.Lstat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement state key was created or inaccessible: %v", err)
	}
	current, err := os.ReadFile(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, current) {
		t.Fatal("existing state database was modified without its key")
	}
	entries, err := os.ReadDir(filepath.Dir(databasePath))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(databasePath) {
		t.Fatalf("unexpected state files created: %v", entries)
	}
}
