package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	agentNATSPolicySyncRequestType  = "policy_sync_request"
	agentNATSPolicySyncSnapshotType = "policy_sync_snapshot"
	agentNATSPolicySyncMaxBytes     = 512 << 10
	agentNATSPolicyDefinitionMaxBytes = 64 << 10
	agentNATSPolicySyncTimeout      = 10 * time.Second
	agentNATSPolicySyncJournalKey   = "policy_sync_latest"
)

type agentNATSPolicySyncRequest struct {
	ProtocolVersion int       \`json:"protocol_version"\`
	Type            string    \`json:"type"\`
	MessageID       string    \`json:"message_id"\`
	DeviceID        string    \`json:"device_id"\`
	KnownDigest     string    \`json:"known_digest,omitempty"\`
	RequestedAt     time.Time \`json:"requested_at"\`
}

type agentNATSPolicySyncPolicy struct {
	AssignmentID     string          \`json:"assignment_id"\`
	PolicyID         string          \`json:"policy_id"\`
	PolicyRevisionID string          \`json:"policy_revision_id"\`
	RevisionNumber   int64           \`json:"revision_number"\`
	PolicyName       string          \`json:"policy_name"\`
	Definition       json.RawMessage \`json:"definition"\`
}

type agentNATSPolicySyncSnapshot struct {
	ProtocolVersion int                         \`json:"protocol_version"\`
	Type            string                      \`json:"type"\`
	MessageID       string                      \`json:"message_id"\`
	DeviceID        string                      \`json:"device_id"\`
	Accepted        bool                        \`json:"accepted"\`
	HTTPStatus      int                         \`json:"http_status"\`
	Status          string                      \`json:"status"\`
	Error           string                      \`json:"error,omitempty"\`
	Digest          string                      \`json:"digest,omitempty"\`
	Unchanged       bool                        \`json:"unchanged,omitempty"\`
	GeneratedAt     time.Time                   \`json:"generated_at"\`
	Policies        []agentNATSPolicySyncPolicy \`json:"policies,omitempty"\`
}

func validateAgentNATSPolicySyncRequest(request agentNATSPolicySyncRequest) error {
	if request.ProtocolVersion != agentNATSWorkMessageVersion ||
		request.Type != agentNATSPolicySyncRequestType ||
		!agentNATSResultUUIDPattern.MatchString(request.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(request.DeviceID) ||
		request.RequestedAt.IsZero() ||
		(request.KnownDigest != "" && (len(request.KnownDigest) != 64 || strings.Trim(request.KnownDigest, "0123456789abcdef") != "")) {
		return errors.New("Agent NATS Policy sync request has an unsupported version or invalid identity, digest, or timestamp")
	}
	return nil
}

func encodeAgentNATSPolicySyncRequest(request agentNATSPolicySyncRequest) ([]byte, error) {
	if err := validateAgentNATSPolicySyncRequest(request); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS Policy sync request: %w", err)
	}
	if len(payload) == 0 || len(payload) > 16<<10 {
		return nil, errors.New("Agent NATS Policy sync request is empty or oversized")
	}
	return payload, nil
}

func validateAgentNATSPolicySyncPolicy(policy agentNATSPolicySyncPolicy) error {
	if !agentNATSResultUUIDPattern.MatchString(policy.AssignmentID) ||
		!agentNATSResultUUIDPattern.MatchString(policy.PolicyID) ||
		!agentNATSResultUUIDPattern.MatchString(policy.PolicyRevisionID) ||
		policy.RevisionNumber < 1 ||
		policy.PolicyName == "" || len(policy.PolicyName) > 100 ||
		strings.TrimSpace(policy.PolicyName) != policy.PolicyName ||
		len(policy.Definition) == 0 || len(policy.Definition) > agentNATSPolicyDefinitionMaxBytes {
		return errors.New("Agent NATS Policy snapshot contains an invalid assignment or revision")
	}
	var definition map[string]json.RawMessage
	if err := json.Unmarshal(policy.Definition, &definition); err != nil || definition == nil {
		return errors.New("Agent NATS Policy definition must be a JSON object")
	}
	return nil
}

func agentNATSPolicySyncDigest(policies []agentNATSPolicySyncPolicy) (string, error) {
	if policies == nil {
		policies = make([]agentNATSPolicySyncPolicy, 0)
	}
	encoded, err := json.Marshal(policies)
	if err != nil {
		return "", fmt.Errorf("encode Agent Policy sync digest input: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func validateAgentNATSPolicySyncSnapshot(snapshot agentNATSPolicySyncSnapshot) error {
	if snapshot.ProtocolVersion != agentNATSWorkMessageVersion ||
		snapshot.Type != agentNATSPolicySyncSnapshotType ||
		!agentNATSResultUUIDPattern.MatchString(snapshot.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(snapshot.DeviceID) ||
		snapshot.GeneratedAt.IsZero() ||
		snapshot.HTTPStatus < 100 || snapshot.HTTPStatus > 599 ||
		snapshot.Accepted != (snapshot.HTTPStatus >= 200 && snapshot.HTTPStatus < 300) {
		return errors.New("Agent NATS Policy sync snapshot has invalid envelope fields")
	}
	if !snapshot.Accepted {
		if snapshot.Status != "rejected" || snapshot.Error == "" || snapshot.Digest != "" ||
			len(snapshot.Policies) != 0 || snapshot.Unchanged {
			return errors.New("Agent NATS Policy sync error acknowledgement has invalid fields")
		}
		return nil
	}
	if snapshot.Status != "snapshot" && snapshot.Status != "unchanged" {
		return errors.New("Agent NATS Policy sync snapshot has an unsupported status")
	}
	if len(snapshot.Digest) != 64 || strings.Trim(snapshot.Digest, "0123456789abcdef") != "" {
		return errors.New("Agent NATS Policy sync snapshot digest is invalid")
	}
	if snapshot.Unchanged {
		if snapshot.Status != "unchanged" || len(snapshot.Policies) != 0 {
			return errors.New("unchanged Agent NATS Policy sync response must not include definitions")
		}
		return nil
	}
	if snapshot.Status != "snapshot" {
		return errors.New("changed Agent NATS Policy sync response must include a full snapshot")
	}
	seen := make(map[string]struct{}, len(snapshot.Policies))
	for _, policy := range snapshot.Policies {
		if err := validateAgentNATSPolicySyncPolicy(policy); err != nil {
			return err
		}
		if _, exists := seen[policy.AssignmentID]; exists {
			return errors.New("Agent NATS Policy sync snapshot contains duplicate assignment IDs")
		}
		seen[policy.AssignmentID] = struct{}{}
	}
	digest, err := agentNATSPolicySyncDigest(snapshot.Policies)
	if err != nil || digest != snapshot.Digest {
		return errors.New("Agent NATS Policy sync digest does not match the supplied policy set")
	}
	return nil
}

func decodeAgentNATSPolicySyncSnapshot(payload []byte) (agentNATSPolicySyncSnapshot, error) {
	if len(payload) == 0 || len(payload) > agentNATSPolicySyncMaxBytes {
		return agentNATSPolicySyncSnapshot{}, errors.New("Agent NATS Policy sync snapshot is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var snapshot agentNATSPolicySyncSnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return agentNATSPolicySyncSnapshot{}, errors.New("Agent NATS Policy sync snapshot is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSPolicySyncSnapshot{}, errors.New("Agent NATS Policy sync snapshot contains trailing JSON")
	}
	if err := validateAgentNATSPolicySyncSnapshot(snapshot); err != nil {
		return agentNATSPolicySyncSnapshot{}, err
	}
	return snapshot, nil
}

// syncPoliciesNATS fetches the exact active assignment snapshot for this device.
// Policy definitions are stored opaquely in the encrypted journal; this function
// intentionally does not interpret, evaluate, or apply their contents.
func (c *Client) syncPoliciesNATS(ctx context.Context) error {
	if c == nil || c.journal == nil || c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return errors.New("Agent NATS Policy sync requires an active authenticated session and encrypted journal")
	}
	if ctx == nil {
		return errors.New("Agent NATS Policy sync context is required")
	}
	if !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) {
		return errors.New("Agent NATS Policy sync device identity is invalid")
	}
	var cached agentNATSPolicySyncSnapshot
	found, err := c.journal.GetJSON(agentNATSPolicySyncJournalKey, &cached)
	if err != nil {
		return fmt.Errorf("read cached Agent Policy snapshot: %w", err)
	}
	knownDigest := ""
	if found {
		if err := validateAgentNATSPolicySyncSnapshot(cached); err != nil || !cached.Accepted || cached.Unchanged {
			return errors.New("cached Agent Policy snapshot is invalid; refusing conditional synchronization")
		}
		if cached.DeviceID != c.cfg.DeviceID {
			return errors.New("cached Agent Policy snapshot belongs to another device")
		}
		knownDigest = cached.Digest
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return err
	}
	request := agentNATSPolicySyncRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type:            agentNATSPolicySyncRequestType,
		MessageID:       messageID,
		DeviceID:        c.cfg.DeviceID,
		KnownDigest:     knownDigest,
		RequestedAt:     time.Now().UTC(),
	}
	payload, err := encodeAgentNATSPolicySyncRequest(request)
	if err != nil {
		return err
	}
	syncCtx, cancel := context.WithTimeout(ctx, agentNATSPolicySyncTimeout)
	defer cancel()
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(syncCtx, subject, payload)
	if err != nil {
		return fmt.Errorf("request Agent Policy snapshot over NATS: %w", err)
	}
	snapshot, err := decodeAgentNATSPolicySyncSnapshot(response)
	if err != nil {
		return err
	}
	if snapshot.MessageID != request.MessageID || snapshot.DeviceID != c.cfg.DeviceID {
		return errors.New("Agent NATS Policy sync response correlation does not match the request")
	}
	if !snapshot.Accepted {
		return &HTTPStatusError{
			StatusCode: snapshot.HTTPStatus,
			Path:       "/api/v1/policy-sync",
			Code:       snapshot.Error,
		}
	}
	if snapshot.Unchanged {
		if !found || cached.Digest != snapshot.Digest || snapshot.Digest != knownDigest {
			return errors.New("Agent NATS Policy sync returned unchanged without a matching cached snapshot")
		}
		return nil
	}
	if err := c.journal.PutJSON(agentNATSPolicySyncJournalKey, snapshot); err != nil {
		return fmt.Errorf("persist encrypted Agent Policy snapshot: %w", err)
	}
	return nil
}
