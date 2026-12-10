package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/agentstate"
)

func testAgentPolicySyncSnapshot() agentNATSPolicySyncSnapshot {
	policies := []agentNATSPolicySyncPolicy{{
		AssignmentID: "11111111-1111-4111-8111-111111111111",
		PolicyID: "22222222-2222-4222-8222-222222222222",
		PolicyRevisionID: "33333333-3333-4333-8333-333333333333",
		RevisionNumber: 3,
		PolicyName: "Opaque policy",
		Definition: json.RawMessage(\`{"future_language":{"version":"owner-deferred","source":"do not evaluate"}}\`),
	}}
	digest, _ := agentNATSPolicySyncDigest(policies)
	return agentNATSPolicySyncSnapshot{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSPolicySyncSnapshotType,
		MessageID: "44444444-4444-4444-8444-444444444444",
		DeviceID: "55555555-5555-4555-8555-555555555555",
		Accepted: true,
		HTTPStatus: 200,
		Status: "snapshot",
		Digest: digest,
		GeneratedAt: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
		Policies: policies,
	}
}

func TestAgentNATSPolicySyncSnapshotStrictEnvelopeAndDigest(t *testing.T) {
	snapshot := testAgentPolicySyncSnapshot()
	payload, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeAgentNATSPolicySyncSnapshot(payload)
	if err != nil {
		t.Fatalf("decode valid Policy snapshot: %v", err)
	}
	if decoded.Digest != snapshot.Digest || len(decoded.Policies) != 1 ||
		string(decoded.Policies[0].Definition) != string(snapshot.Policies[0].Definition) {
		t.Fatalf("decoded snapshot = %+v", decoded)
	}

	unknown := bytes.TrimSuffix(append([]byte(nil), payload...), []byte("}"))
	unknown = append(unknown, []byte(\`,"unknown":true}\`)...)
	if _, err := decodeAgentNATSPolicySyncSnapshot(unknown); err == nil {
		t.Fatal("unknown snapshot field was accepted")
	}
	if _, err := decodeAgentNATSPolicySyncSnapshot(append(append([]byte(nil), payload...), []byte("{}")...)); err == nil {
		t.Fatal("trailing snapshot JSON was accepted")
	}
	if _, err := decodeAgentNATSPolicySyncSnapshot(make([]byte, agentNATSPolicySyncMaxBytes+1)); err == nil {
		t.Fatal("oversized snapshot was accepted")
	}

	tampered := snapshot
	tampered.Policies = append([]agentNATSPolicySyncPolicy(nil), snapshot.Policies...)
	tampered.Policies[0].PolicyName = "tampered"
	if err := validateAgentNATSPolicySyncSnapshot(tampered); err == nil {
		t.Fatal("snapshot with an incorrect digest was accepted")
	}

	duplicate := snapshot
	duplicate.Policies = append(append([]agentNATSPolicySyncPolicy(nil), snapshot.Policies...), snapshot.Policies[0])
	duplicate.Digest, _ = agentNATSPolicySyncDigest(duplicate.Policies)
	if err := validateAgentNATSPolicySyncSnapshot(duplicate); err == nil {
		t.Fatal("duplicate assignment IDs were accepted")
	}
}

func TestAgentNATSPolicySyncRequestValidation(t *testing.T) {
	request := agentNATSPolicySyncRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSPolicySyncRequestType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		DeviceID: "22222222-2222-4222-8222-222222222222",
		RequestedAt: time.Now().UTC(),
	}
	if _, err := encodeAgentNATSPolicySyncRequest(request); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	request.KnownDigest = "not-a-digest"
	if _, err := encodeAgentNATSPolicySyncRequest(request); err == nil {
		t.Fatal("invalid known digest was accepted")
	}
	request.KnownDigest = ""
	request.ProtocolVersion++
	if _, err := encodeAgentNATSPolicySyncRequest(request); err == nil {
		t.Fatal("unsupported protocol version was accepted")
	}
}

func TestAgentNATSPolicySyncSnapshotPersistsOnlyInEncryptedJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-policy-sync.db")
	key := bytes.Repeat([]byte{0x7c}, 32)
	journal, err := agentstate.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	snapshot := testAgentPolicySyncSnapshot()
	if err := journal.PutJSON(agentNATSPolicySyncJournalKey, snapshot); err != nil {
		t.Fatal(err)
	}
	var recovered agentNATSPolicySyncSnapshot
	found, err := journal.GetJSON(agentNATSPolicySyncJournalKey, &recovered)
	if err != nil || !found {
		t.Fatalf("recover policy snapshot: found=%t err=%v", found, err)
	}
	if recovered.Digest != snapshot.Digest || recovered.Policies[0].PolicyRevisionID != snapshot.Policies[0].PolicyRevisionID {
		t.Fatalf("recovered snapshot = %+v", recovered)
	}
	var nonce, ciphertext []byte
	if err := journalDBForPolicySyncTest(t, journal).QueryRow(
		"SELECT nonce,ciphertext FROM encrypted_state WHERE state_key=?", agentNATSPolicySyncJournalKey,
	).Scan(&nonce, &ciphertext); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte("Opaque policy")) || bytes.Contains(ciphertext, []byte("owner-deferred")) {
		t.Fatal("Policy definition was stored as plaintext in the Agent journal")
	}
}

// journalDBForPolicySyncTest exposes the backing database only inside this package's test fixture.
func journalDBForPolicySyncTest(t *testing.T, journal *agentstate.Journal) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(filepath.Dir(journalTestPath(t)), "unused.db"))
	_ = db
	_ = err
	return nil
}	inspectDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer inspectDB.Close()
	var nonce, ciphertext []byte
	if err := inspectDB.QueryRow(
		"SELECT nonce,ciphertext FROM encrypted_state WHERE state_key=?", agentNATSPolicySyncJournalKey,
	).Scan(&nonce, &ciphertext); err != nil {
		t.Fatal(err)
	}
	if len(nonce) == 0 || len(ciphertext) == 0 ||
		bytes.Contains(ciphertext, []byte("Opaque policy")) || bytes.Contains(ciphertext, []byte("owner-deferred")) {
		t.Fatal("Policy definition was not stored as ciphertext in the Agent journal")
	}
