package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/signing"
)

const (
	instructionSignerTrustJournalKey = "instruction_signing.trust"
	instructionSignerTrustMaxKeys = 64
	instructionSignerTrustMaxTombstones = 4096
)

type instructionSigningTrustKey struct {
	KeyID             string `json:"key_id"`
	Algorithm         string `json:"algorithm"`
	PublicKeyBase64   string `json:"public_key_base64"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	Status            string `json:"status"`
}

type instructionSigningTrustTombstone struct {
	KeyID             string `json:"key_id"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
}

type instructionSigningTrustResponse struct {
	ProtocolVersion int                           `json:"protocol_version"`
	DeviceID        string                        `json:"device_id"`
	Keys            []instructionSigningTrustKey `json:"keys"`
}

type instructionSigningTrustSnapshot struct {
	ProtocolVersion int                                `json:"protocol_version"`
	DeviceID        string                             `json:"device_id"`
	RetrievedAt     string                             `json:"retrieved_at"`
	Keys            []instructionSigningTrustKey       `json:"keys"`
	Tombstones      []instructionSigningTrustTombstone `json:"tombstones,omitempty"`
}

// refreshInstructionSigningTrust fetches the public key set exclusively over
// the separately trusted Server CA + endpoint certificate mTLS transport.
// Legacy bearer-only Agents do not receive signer trust through this path.
func (c *Client) refreshInstructionSigningTrust(ctx context.Context) error {
	if c == nil {
		return errors.New("Agent client is unavailable")
	}
	if c.cfg.AgentAPIURL == "" {
		return nil
	}
	if c.journal == nil {
		return errors.New("encrypted Agent state journal is required for instruction signer trust")
	}
	if strings.TrimSpace(c.cfg.ServerCAFile) == "" {
		return errors.New("server_ca_file is required before accepting instruction signer trust")
	}
	if !validEndpointDeviceID(c.cfg.DeviceID) {
		return errors.New("valid endpoint device ID is required for instruction signer trust")
	}

	var received instructionSigningTrustResponse
	path := "/api/v1/devices/" + c.cfg.DeviceID + "/instruction-signing-keys"
	if err := c.request(ctx, "GET", path, nil, &received, c.cfg.DeviceToken); err != nil {
		return fmt.Errorf("retrieve instruction signer trust over device mTLS: %w", err)
	}
	if err := validateInstructionSigningTrustResponse(received, c.cfg.DeviceID); err != nil {
		return fmt.Errorf("reject Server instruction signer trust response: %w", err)
	}

	snapshot := instructionSigningTrustSnapshot{
		ProtocolVersion: received.ProtocolVersion,
		DeviceID: received.DeviceID,
		RetrievedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Keys: append([]instructionSigningTrustKey(nil), received.Keys...),
	}
	var previous instructionSigningTrustSnapshot
	found, err := c.journal.GetJSON(instructionSignerTrustJournalKey, &previous)
	if err != nil {
		return fmt.Errorf("read previous encrypted instruction signer trust: %w", err)
	}
	if found {
		if err := validateInstructionSigningTrustSnapshot(previous, c.cfg.DeviceID); err != nil {
			return fmt.Errorf("existing encrypted instruction signer trust is invalid: %w", err)
		}
		tombstones, err := reconcileInstructionSigningTrust(previous, snapshot)
		if err != nil {
			return err
		}
		snapshot.Tombstones = tombstones
	}
	if len(snapshot.Tombstones) > instructionSignerTrustMaxTombstones {
		return errors.New("instruction signer trust history exceeds the supported limit")
	}
	if err := c.journal.PutJSON(instructionSignerTrustJournalKey, snapshot); err != nil {
		return fmt.Errorf("persist authenticated instruction signer trust: %w", err)
	}
	return nil
}

func validateInstructionSigningTrustResponse(response instructionSigningTrustResponse, expectedDeviceID string) error {
	if response.ProtocolVersion != 1 {
		return fmt.Errorf("unsupported trust protocol version %d", response.ProtocolVersion)
	}
	if !validEndpointDeviceID(expectedDeviceID) || response.DeviceID != expectedDeviceID {
		return errors.New("trust response device identity does not match this Agent")
	}
	if len(response.Keys) > instructionSignerTrustMaxKeys {
		return fmt.Errorf("trust response exceeds the %d-key limit", instructionSignerTrustMaxKeys)
	}
	seenIDs := make(map[string]string, len(response.Keys))
	seenFingerprints := make(map[string]string, len(response.Keys))
	activeCount := 0
	for index, key := range response.Keys {
		if err := validateInstructionSigningTrustKey(key); err != nil {
			return fmt.Errorf("trust key %d: %w", index, err)
		}
		if key.Status == "active" {
			activeCount++
		}
		if previous, exists := seenIDs[key.KeyID]; exists {
			return fmt.Errorf("trust response contains duplicate key ID %q (fingerprints %s and %s)", key.KeyID, previous, key.FingerprintSHA256)
		}
		if previous, exists := seenFingerprints[key.FingerprintSHA256]; exists {
			return fmt.Errorf("trust response aliases one public key as %q and %q", previous, key.KeyID)
		}
		seenIDs[key.KeyID] = key.FingerprintSHA256
		seenFingerprints[key.FingerprintSHA256] = key.KeyID
	}
	if activeCount > 1 {
		return errors.New("trust response contains more than one active signer")
	}
	return nil
}

func validateInstructionSigningTrustKey(key instructionSigningTrustKey) error {
	if err := validateInstructionSignerKeyID(key.KeyID); err != nil {
		return err
	}
	if key.Algorithm != signing.Algorithm {
		return fmt.Errorf("key %q uses unsupported algorithm %q", key.KeyID, key.Algorithm)
	}
	if key.Status != "active" && key.Status != "retiring" {
		return fmt.Errorf("key %q has an invalid distributable status %q", key.KeyID, key.Status)
	}
	if key.PublicKeyBase64 == "" || strings.TrimSpace(key.PublicKeyBase64) != key.PublicKeyBase64 {
		return fmt.Errorf("key %q public key encoding is empty or whitespace-padded", key.KeyID)
	}
	encoded, err := base64.StdEncoding.Strict().DecodeString(key.PublicKeyBase64)
	if err != nil || base64.StdEncoding.EncodeToString(encoded) != key.PublicKeyBase64 {
		return fmt.Errorf("key %q public key is not canonical standard base64", key.KeyID)
	}
	if _, err := signing.ParsePublicKey(encoded); err != nil {
		return fmt.Errorf("key %q public key is invalid: %w", key.KeyID, err)
	}
	digest := sha256.Sum256(encoded)
	fingerprint := hex.EncodeToString(digest[:])
	if key.FingerprintSHA256 != fingerprint {
		return fmt.Errorf("key %q fingerprint does not match its public key", key.KeyID)
	}
	return nil
}

func validateInstructionSignerKeyID(keyID string) error {
	if len(keyID) == 0 || len(keyID) > 64 {
		return errors.New("instruction signer key ID must contain 1 to 64 bytes")
	}
	for _, character := range keyID {
		if !(character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '.' || character == '_' || character == '-') {
			return errors.New("instruction signer key ID contains an unsupported character")
		}
	}
	return nil
}

func validateInstructionSigningTrustSnapshot(snapshot instructionSigningTrustSnapshot, expectedDeviceID string) error {
	response := instructionSigningTrustResponse{
		ProtocolVersion: snapshot.ProtocolVersion,
		DeviceID: snapshot.DeviceID,
		Keys: snapshot.Keys,
	}
	if err := validateInstructionSigningTrustResponse(response, expectedDeviceID); err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339Nano, snapshot.RetrievedAt); err != nil {
		return fmt.Errorf("trust snapshot retrieval time is invalid: %w", err)
	}
	if len(snapshot.Tombstones) > instructionSignerTrustMaxTombstones {
		return errors.New("trust tombstone history exceeds the supported limit")
	}
	seenIDs := make(map[string]string, len(snapshot.Tombstones)+len(snapshot.Keys))
	seenFingerprints := make(map[string]string, len(snapshot.Tombstones)+len(snapshot.Keys))
	for _, tombstone := range snapshot.Tombstones {
		if err := validateInstructionSignerKeyID(tombstone.KeyID); err != nil {
			return fmt.Errorf("invalid trust tombstone key ID: %w", err)
		}
		if len(tombstone.FingerprintSHA256) != sha256.Size*2 {
			return fmt.Errorf("trust tombstone %q has an invalid fingerprint size", tombstone.KeyID)
		}
		decoded, err := hex.DecodeString(tombstone.FingerprintSHA256)
		if err != nil || hex.EncodeToString(decoded) != tombstone.FingerprintSHA256 {
			return fmt.Errorf("trust tombstone %q has a non-canonical fingerprint", tombstone.KeyID)
		}
		if previous, ok := seenIDs[tombstone.KeyID]; ok && previous != tombstone.FingerprintSHA256 {
			return fmt.Errorf("trust history reuses key ID %q with different fingerprints", tombstone.KeyID)
		}
		if previous, ok := seenFingerprints[tombstone.FingerprintSHA256]; ok && previous != tombstone.KeyID {
			return fmt.Errorf("trust history aliases public key fingerprint between %q and %q", previous, tombstone.KeyID)
		}
		seenIDs[tombstone.KeyID] = tombstone.FingerprintSHA256
		seenFingerprints[tombstone.FingerprintSHA256] = tombstone.KeyID
	}
	for _, key := range snapshot.Keys {
		if previous, ok := seenIDs[key.KeyID]; ok {
			return fmt.Errorf("current signer key %q was already retired with fingerprint %s", key.KeyID, previous)
		}
		if previous, ok := seenFingerprints[key.FingerprintSHA256]; ok {
			return fmt.Errorf("current signer key %q reuses retired fingerprint from %q", key.KeyID, previous)
		}
	}
	return nil
}

func reconcileInstructionSigningTrust(previous, next instructionSigningTrustSnapshot) ([]instructionSigningTrustTombstone, error) {
	tombstones := append([]instructionSigningTrustTombstone(nil), previous.Tombstones...)
	retiredIDs := make(map[string]string, len(tombstones))
	retiredFingerprints := make(map[string]string, len(tombstones))
	previousIDs := make(map[string]string, len(previous.Keys))
	previousFingerprints := make(map[string]string, len(previous.Keys))
	for _, tombstone := range tombstones {
		retiredIDs[tombstone.KeyID] = tombstone.FingerprintSHA256
		retiredFingerprints[tombstone.FingerprintSHA256] = tombstone.KeyID
	}
	for _, key := range previous.Keys {
		previousIDs[key.KeyID] = key.FingerprintSHA256
		previousFingerprints[key.FingerprintSHA256] = key.KeyID
	}
	nextIDs := make(map[string]string, len(next.Keys))
	for _, key := range next.Keys {
		nextIDs[key.KeyID] = key.FingerprintSHA256
		if previousFingerprint, ok := retiredIDs[key.KeyID]; ok {
			return nil, fmt.Errorf("Server attempted to reintroduce retired instruction signer key ID %q (previous fingerprint %s)", key.KeyID, previousFingerprint)
		}
		if previousID, ok := retiredFingerprints[key.FingerprintSHA256]; ok {
			return nil, fmt.Errorf("Server attempted to reintroduce retired signer fingerprint under key ID %q (previous ID %s)", key.KeyID, previousID)
		}
		if previousFingerprint, ok := previousIDs[key.KeyID]; ok && previousFingerprint != key.FingerprintSHA256 {
			return nil, fmt.Errorf("Server changed public key material for existing instruction signer ID %q", key.KeyID)
		}
		if previousID, ok := previousFingerprints[key.FingerprintSHA256]; ok && previousID != key.KeyID {
			return nil, fmt.Errorf("Server attempted to alias existing signer fingerprint under key ID %q (previous ID %s)", key.KeyID, previousID)
		}
	}
	for _, previousKey := range previous.Keys {
		if _, ok := nextIDs[previousKey.KeyID]; ok {
			continue
		}
		tombstones = append(tombstones, instructionSigningTrustTombstone{
			KeyID: previousKey.KeyID, FingerprintSHA256: previousKey.FingerprintSHA256,
		})
	}
	return tombstones, nil
}
