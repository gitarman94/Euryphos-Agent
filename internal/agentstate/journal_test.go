package agentstate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJournalPutJSONIfAbsentDeduplicatesWithoutOverwriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-inbox.db")
	key := bytes.Repeat([]byte{0x71}, keyBytes)
	journal, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	first := map[string]any{
		"message_id": "notification-001",
		"device_id": "device-001",
		"type": "work_available",
	}
	inserted, err := journal.PutJSONIfAbsent("nats_inbox:notification-001", first)
	if err != nil || !inserted {
		t.Fatalf("first inbox insert = (%t, %v), want (true, nil)", inserted, err)
	}
	inserted, err = journal.PutJSONIfAbsent("nats_inbox:notification-001", first)
	if err != nil || inserted {
		t.Fatalf("duplicate inbox insert = (%t, %v), want (false, nil)", inserted, err)
	}
	conflicting := map[string]any{
		"message_id": "notification-001",
		"device_id": "different-device",
		"type": "work_available",
	}
	if inserted, err := journal.PutJSONIfAbsent("nats_inbox:notification-001", conflicting); err == nil || inserted {
		t.Fatalf("conflicting inbox duplicate = (%t, %v), want rejection", inserted, err)
	}
	var stored map[string]any
	found, err := journal.GetJSON("nats_inbox:notification-001", &stored)
	if err != nil || !found || stored["device_id"] != "device-001" {
		t.Fatalf("original inbox value was overwritten: found=%t stored=%#v err=%v", found, stored, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The message ID is deliberately the non-sensitive logical lookup key;
	// the device identity and message body must remain encrypted.
	for _, secret := range []string{"device-001", "work_available"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("SQLite database contains plaintext inbox value %q", secret)
		}
	}
}

func TestJournalPutJSONIfAbsentRejectsInvalidKey(t *testing.T) {
	journal, err := Open(filepath.Join(t.TempDir(), "agent-state-invalid-key.db"), bytes.Repeat([]byte{0x72}, keyBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if _, err := journal.PutJSONIfAbsent("../nats/inbox", map[string]string{"id":"x"}); err == nil {
		t.Fatal("path-like encrypted inbox key was accepted")
	}
}

func TestJournalPersistsEncryptedJSONAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-state.db")
	key := bytes.Repeat([]byte{0x5a}, keyBytes)
	first, err := Open(path, key)
	if err != nil { t.Fatal(err) }
	value := map[string]any{
		"id": "sensitive-job-id",
		"claim_id": "sensitive-claim-id",
		"result": map[string]any{"private_output": "do-not-store-in-plaintext"},
	}
	if err := first.PutJSON("pending_job", value); err != nil { t.Fatal(err) }
	if err := first.Close(); err != nil { t.Fatal(err) }

	raw, err := os.ReadFile(path)
	if err != nil { t.Fatal(err) }
	for _, secret := range []string{"sensitive-job-id", "sensitive-claim-id", "do-not-store-in-plaintext"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("SQLite database contains plaintext secret %q", secret)
		}
	}

	second, err := Open(path, key)
	if err != nil { t.Fatal(err) }
	defer second.Close()
	var restored map[string]any
	found, err := second.GetJSON("pending_job", &restored)
	if err != nil { t.Fatal(err) }
	if !found { t.Fatal("persisted pending job was not found after restart") }
	if restored["id"] != value["id"] || restored["claim_id"] != value["claim_id"] {
		t.Fatalf("restored state = %#v, want %#v", restored, value)
	}
}

func TestJournalRejectsWrongKeyAndTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-state.db")
	key := bytes.Repeat([]byte{0x11}, keyBytes)
	journal, err := Open(path, key)
	if err != nil { t.Fatal(err) }
	if err := journal.PutJSON("pending_job", map[string]string{"id":"job-1"}); err != nil { t.Fatal(err) }

	var wrong map[string]string
	wrongKey, err := Open(path, bytes.Repeat([]byte{0x22}, keyBytes))
	if err != nil { t.Fatal(err) }
	if _, err := wrongKey.GetJSON("pending_job", &wrong); err == nil || !strings.Contains(err.Error(), "authenticate") {
		t.Fatalf("wrong encryption key was not rejected: %v", err)
	}
	_ = wrongKey.Close()

	var ciphertext []byte
	if err := journal.db.QueryRow("SELECT ciphertext FROM encrypted_state WHERE state_key=?", "pending_job").Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) == 0 { t.Fatal("journal ciphertext is empty") }
	ciphertext[0] ^= 0xff
	if _, err := journal.db.Exec("UPDATE encrypted_state SET ciphertext=? WHERE state_key=?", ciphertext, "pending_job"); err != nil {
		t.Fatal(err)
	}
	if _, err := journal.GetJSON("pending_job", &wrong); err == nil || !strings.Contains(err.Error(), "authenticate") {
		t.Fatalf("modified ciphertext was not rejected: %v", err)
	}
	_ = journal.Close()
}

func TestJournalBindsCiphertextToLogicalStateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-state.db")
	journal, err := Open(path, bytes.Repeat([]byte{0x33}, keyBytes))
	if err != nil { t.Fatal(err) }
	defer journal.Close()
	if err := journal.PutJSON("pending_job", map[string]string{"id":"job-1"}); err != nil { t.Fatal(err) }
	if _, err := journal.db.Exec("UPDATE encrypted_state SET state_key=? WHERE state_key=?", "other_state", "pending_job"); err != nil {
		t.Fatal(err)
	}
	var value map[string]string
	if _, err := journal.GetJSON("other_state", &value); err == nil || !strings.Contains(err.Error(), "authenticate") {
		t.Fatalf("ciphertext was not bound to its logical state key: %v", err)
	}
}

func TestJournalValidatesKeysAndEncryptionKeyLength(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-state.db")
	if _, err := Open(path, []byte("short")); err == nil {
		t.Fatal("short encryption key was accepted")
	}
	journal, err := Open(path, bytes.Repeat([]byte{0x44}, keyBytes))
	if err != nil { t.Fatal(err) }
	defer journal.Close()
	if err := journal.PutJSON("../pending", map[string]string{"id":"job-1"}); err == nil {
		t.Fatal("path-like state key was accepted")
	}
	if err := journal.Delete("missing"); err != nil {
		t.Fatalf("deleting a missing key should be idempotent: %v", err)
	}
}
