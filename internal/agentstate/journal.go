// Package agentstate provides an encrypted, durable SQLite journal for
// endpoint execution state. Only ciphertext and non-sensitive row metadata
// are stored in SQLite; each value is authenticated with its logical key.
package agentstate

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	_ "modernc.org/sqlite"
)

const (
	keyBytes = 32
	aadPrefix = "euryphos-agent-state/v1/"
)

type Journal struct {
	db   *sql.DB
	aead cipher.AEAD
}

// Open opens the encrypted Agent state database.
func Open(path string, key []byte) (*Journal, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("agent state database path is required")
	}
	if len(key) != keyBytes {
		return nil, fmt.Errorf("agent state encryption key must be %d bytes", keyBytes)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize agent state encryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize agent state authentication: %w", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open agent state SQLite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	fail := func(err error) (*Journal, error) {
		_ = db.Close()
		return nil, err
	}
	for _, statement := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=FULL",
		"PRAGMA foreign_keys=ON",
		"PRAGMA busy_timeout=5000",
		`CREATE TABLE IF NOT EXISTS encrypted_state (
			state_key TEXT PRIMARY KEY,
			nonce BLOB NOT NULL,
			ciphertext BLOB NOT NULL,
			updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			return fail(fmt.Errorf("initialize agent state SQLite database: %w", err))
		}
	}
	return &Journal{db: db, aead: aead}, nil
}

// PutJSON stores a JSON value in the encrypted state journal.
func (j *Journal) PutJSON(key string, value any) error {
	if j == nil || j.db == nil {
		return errors.New("agent state journal is not open")
	}
	if err := validateKey(key); err != nil {
		return err
	}
	plain, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode agent state %q: %w", key, err)
	}
	nonce := make([]byte, j.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate agent state nonce: %w", err)
	}
	ciphertext := j.aead.Seal(nil, nonce, plain, []byte(aadPrefix+key))
	if _, err := j.db.Exec(`
		INSERT INTO encrypted_state(state_key,nonce,ciphertext,updated_at)
		VALUES(?,?,?,CURRENT_TIMESTAMP)
		ON CONFLICT(state_key) DO UPDATE SET
			nonce=excluded.nonce,
			ciphertext=excluded.ciphertext,
			updated_at=CURRENT_TIMESTAMP
	`, key, nonce, ciphertext); err != nil {
		return fmt.Errorf("persist encrypted agent state %q: %w", key, err)
	}
	return nil
}

// PutJSONIfAbsent stores a value only when the logical key is new. A byte-for-byte
// duplicate is idempotent; a different value under the same key is rejected
// rather than overwriting previously accepted inbox state.
func (j *Journal) PutJSONIfAbsent(key string, value any) (bool, error) {
	if j == nil || j.db == nil {
		return false, errors.New("agent state journal is not open")
	}
	if err := validateKey(key); err != nil {
		return false, err
	}
	plain, err := json.Marshal(value)
	if err != nil {
		return false, fmt.Errorf("encode agent state %q: %w", key, err)
	}
	nonce := make([]byte, j.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return false, fmt.Errorf("generate agent state nonce: %w", err)
	}
	ciphertext := j.aead.Seal(nil, nonce, plain, []byte(aadPrefix+key))
	result, err := j.db.Exec(`
		INSERT INTO encrypted_state(state_key,nonce,ciphertext,updated_at)
		VALUES(?,?,?,CURRENT_TIMESTAMP)
		ON CONFLICT(state_key) DO NOTHING
	`, key, nonce, ciphertext)
	if err != nil {
		return false, fmt.Errorf("persist encrypted agent state %q if absent: %w", key, err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("inspect encrypted agent state insert result: %w", err)
	}
	if inserted == 1 {
		return true, nil
	}
	var existingNonce, existingCiphertext []byte
	if err := j.db.QueryRow("SELECT nonce,ciphertext FROM encrypted_state WHERE state_key=?", key).
		Scan(&existingNonce, &existingCiphertext); err != nil {
		return false, fmt.Errorf("read existing encrypted agent state %q after duplicate insert: %w", key, err)
	}
	if len(existingNonce) != j.aead.NonceSize() || len(existingCiphertext) < j.aead.Overhead() {
		return false, fmt.Errorf("existing encrypted agent state %q is malformed", key)
	}
	existingPlain, err := j.aead.Open(nil, existingNonce, existingCiphertext, []byte(aadPrefix+key))
	if err != nil {
		return false, fmt.Errorf("authenticate existing encrypted agent state %q: %w", key, err)
	}
	if !bytes.Equal(existingPlain, plain) {
		return false, fmt.Errorf("encrypted agent state %q already contains a different value", key)
	}
	return false, nil
}

// GetJSON loads and decodes a JSON value from the state journal.
func (j *Journal) GetJSON(key string, destination any) (bool, error) {
	if j == nil || j.db == nil {
		return false, errors.New("agent state journal is not open")
	}
	if err := validateKey(key); err != nil {
		return false, err
	}
	var nonce, ciphertext []byte
	err := j.db.QueryRow("SELECT nonce,ciphertext FROM encrypted_state WHERE state_key=?", key).Scan(&nonce, &ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read encrypted agent state %q: %w", key, err)
	}
	if len(nonce) != j.aead.NonceSize() || len(ciphertext) < j.aead.Overhead() {
		return false, fmt.Errorf("encrypted agent state %q is malformed", key)
	}
	plain, err := j.aead.Open(nil, nonce, ciphertext, []byte(aadPrefix+key))
	if err != nil {
		return false, fmt.Errorf("authenticate encrypted agent state %q: %w", key, err)
	}
	if err := json.Unmarshal(plain, destination); err != nil {
		return false, fmt.Errorf("decode encrypted agent state %q: %w", key, err)
	}
	return true, nil
}

// KeysWithPrefix returns journal keys matching a prefix.
func (j *Journal) KeysWithPrefix(prefix string) ([]string, error) {
	if j == nil || j.db == nil {
		return nil, errors.New("agent state journal is not open")
	}
	if err := validateKey(prefix); err != nil {
		return nil, err
	}
	rows, err := j.db.Query(
		"SELECT state_key FROM encrypted_state WHERE substr(state_key,1,?)=? ORDER BY state_key",
		len(prefix), prefix,
	)
	if err != nil { return nil, fmt.Errorf("list encrypted agent state keys: %w", err) }
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil { return nil, fmt.Errorf("read encrypted agent state key: %w", err) }
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil { return nil, fmt.Errorf("iterate encrypted agent state keys: %w", err) }
	return keys, nil
}

// Delete removes a value from the state journal.
func (j *Journal) Delete(key string) error {
	if j == nil || j.db == nil {
		return errors.New("agent state journal is not open")
	}
	if err := validateKey(key); err != nil {
		return err
	}
	if _, err := j.db.Exec("DELETE FROM encrypted_state WHERE state_key=?", key); err != nil {
		return fmt.Errorf("delete agent state %q: %w", key, err)
	}
	return nil
}

// Close closes the encrypted Agent state database.
func (j *Journal) Close() error {
	if j == nil || j.db == nil {
		return nil
	}
	return j.db.Close()
}

// validateKey validates a key used to address a journal entry.
func validateKey(key string) error {
	if key == "" || len(key) > 128 || strings.TrimSpace(key) != key {
		return errors.New("agent state key must contain 1 to 128 non-whitespace characters")
	}
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
			return errors.New("agent state key contains unsupported characters")
		}
	}
	return nil
}
