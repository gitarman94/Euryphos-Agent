package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	agentNATSInventoryUploadType      = "inventory_upload"
	agentNATSInventoryUploadAckType   = "inventory_upload_ack"
	agentNATSInventoryUploadMaxBytes  = 240 << 10
	agentNATSInventoryPayloadMaxBytes = 7 << 20
	agentNATSInventoryRequestTimeout  = 5 * time.Second
	agentNATSInventoryJournalPrefix   = "inventory_pending:"
)

type PendingInventoryUpload struct {
	MessageID    string          `json:"message_id"`
	DeviceID     string          `json:"device_id"`
	Category     string          `json:"category"`
	ObservedAt   time.Time       `json:"observed_at"`
	PayloadSHA256 string         `json:"payload_sha256"`
	Payload      json.RawMessage `json:"payload"`
}

type agentNATSInventoryUploadMessage struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	DeviceID        string    `json:"device_id"`
	Category        string    `json:"category"`
	ObservedAt      time.Time `json:"observed_at"`
	PayloadEncoding string    `json:"payload_encoding"`
	PayloadSHA256   string    `json:"payload_sha256"`
	PayloadBase64   string    `json:"payload_base64"`
}

type agentNATSInventoryUploadAck struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	DeviceID        string    `json:"device_id"`
	Category        string    `json:"category"`
	ObservedAt      time.Time `json:"observed_at"`
	PayloadSHA256   string    `json:"payload_sha256"`
	Accepted        bool      `json:"accepted"`
	HTTPStatus      int       `json:"http_status"`
	Status          string    `json:"status,omitempty"`
	Error           string    `json:"error,omitempty"`
}

func validAgentNATSInventoryCategory(category string) bool {
	switch category {
	case "system", "network", "storage", "services", "software":
		return true
	default:
		return false
	}
}

func agentNATSInventoryPayloadSHA256(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func newPendingInventoryUpload(deviceID, category string, value any, observedAt time.Time) (PendingInventoryUpload, error) {
	if !agentNATSResultUUIDPattern.MatchString(deviceID) || !validAgentNATSInventoryCategory(category) || observedAt.IsZero() {
		return PendingInventoryUpload{}, errors.New("Agent inventory upload identity, category or timestamp is invalid")
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return PendingInventoryUpload{}, fmt.Errorf("encode %s inventory snapshot: %w", category, err)
	}
	if len(payload) == 0 || len(payload) > agentNATSInventoryPayloadMaxBytes || !json.Valid(payload) {
		return PendingInventoryUpload{}, fmt.Errorf("%s inventory snapshot is empty, invalid or larger than %d bytes", category, agentNATSInventoryPayloadMaxBytes)
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return PendingInventoryUpload{}, errors.New("inventory payload must be a JSON object or array")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return PendingInventoryUpload{}, err
	}
	return PendingInventoryUpload{
		MessageID: messageID,
		DeviceID: deviceID,
		Category: category,
		ObservedAt: observedAt.UTC(),
		PayloadSHA256: agentNATSInventoryPayloadSHA256(payload),
		Payload: append(json.RawMessage(nil), payload...),
	}, nil
}

func validatePendingInventoryUpload(pending PendingInventoryUpload) error {
	if !agentNATSResultUUIDPattern.MatchString(pending.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(pending.DeviceID) ||
		!validAgentNATSInventoryCategory(pending.Category) ||
		pending.ObservedAt.IsZero() ||
		len(pending.Payload) == 0 || len(pending.Payload) > agentNATSInventoryPayloadMaxBytes ||
		!json.Valid(pending.Payload) ||
		agentNATSInventoryPayloadSHA256(pending.Payload) != pending.PayloadSHA256 {
		return errors.New("pending Agent inventory upload has invalid identity, payload or digest")
	}
	trimmed := bytes.TrimSpace(pending.Payload)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return errors.New("pending Agent inventory payload must be a JSON object or array")
	}
	return nil
}

func encodeAgentNATSInventoryUpload(pending PendingInventoryUpload) ([]byte, error) {
	if err := validatePendingInventoryUpload(pending); err != nil {
		return nil, err
	}
	var compressed bytes.Buffer
	writer, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if err != nil {
		return nil, fmt.Errorf("create Agent inventory compression writer: %w", err)
	}
	writer.Header.ModTime = time.Time{}
	writer.Header.Name = ""
	writer.Header.Comment = ""
	writer.Header.OS = 255
	if _, err := writer.Write(pending.Payload); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("compress Agent inventory payload: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish Agent inventory compression: %w", err)
	}
	message := agentNATSInventoryUploadMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSInventoryUploadType,
		MessageID: pending.MessageID,
		DeviceID: pending.DeviceID,
		Category: pending.Category,
		ObservedAt: pending.ObservedAt.UTC(),
		PayloadEncoding: "gzip+base64",
		PayloadSHA256: pending.PayloadSHA256,
		PayloadBase64: base64.StdEncoding.EncodeToString(compressed.Bytes()),
	}
	payload, err := json.Marshal(message)
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS inventory upload: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSInventoryUploadMaxBytes {
		return nil, fmt.Errorf("compressed %s inventory upload exceeds the %d-byte NATS limit", pending.Category, agentNATSInventoryUploadMaxBytes)
	}
	return payload, nil
}

func decodeAgentNATSInventoryUploadAck(payload []byte) (agentNATSInventoryUploadAck, error) {
	if len(payload) == 0 || len(payload) > 4<<10 {
		return agentNATSInventoryUploadAck{}, errors.New("Agent NATS inventory acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSInventoryUploadAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSInventoryUploadAck{}, errors.New("Agent NATS inventory acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSInventoryUploadAck{}, errors.New("Agent NATS inventory acknowledgement contains trailing JSON")
	}
	if ack.ProtocolVersion != agentNATSWorkMessageVersion || ack.Type != agentNATSInventoryUploadAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		!validAgentNATSInventoryCategory(ack.Category) ||
		ack.ObservedAt.IsZero() ||
		len(ack.PayloadSHA256) != 64 || strings.ToLower(ack.PayloadSHA256) != ack.PayloadSHA256 ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return agentNATSInventoryUploadAck{}, errors.New("Agent NATS inventory acknowledgement has invalid identity or status")
	}
	if _, err := hex.DecodeString(ack.PayloadSHA256); err != nil {
		return agentNATSInventoryUploadAck{}, errors.New("Agent NATS inventory acknowledgement digest is invalid")
	}
	if ack.Accepted {
		if ack.Error != "" || (ack.Status != "recorded" && ack.Status != "duplicate_ignored" && ack.Status != "stale_ignored") {
			return agentNATSInventoryUploadAck{}, errors.New("Agent NATS inventory acknowledgement has an unsupported success status")
		}
	} else if ack.Status != "" || ack.Error == "" || len(ack.Error) > 128 {
		return agentNATSInventoryUploadAck{}, errors.New("Agent NATS inventory rejection contains invalid fields")
	}
	return ack, nil
}

func validateAgentNATSInventoryUploadCorrelation(ack agentNATSInventoryUploadAck, pending PendingInventoryUpload) error {
	if ack.MessageID != pending.MessageID || ack.DeviceID != pending.DeviceID ||
		ack.Category != pending.Category || !ack.ObservedAt.Equal(pending.ObservedAt) ||
		ack.PayloadSHA256 != pending.PayloadSHA256 {
		return errors.New("NATS inventory acknowledgement correlation does not match the pending snapshot")
	}
	if !ack.Accepted {
		return &HTTPStatusError{
			StatusCode: ack.HTTPStatus,
			Path: "/api/v1/devices/" + pending.DeviceID + "/inventory",
			Code: ack.Error,
		}
	}
	return nil
}

func inventoryJournalKey(category string) (string, error) {
	if !validAgentNATSInventoryCategory(category) {
		return "", errors.New("unsupported Agent inventory category")
	}
	return agentNATSInventoryJournalPrefix + category, nil
}

func (c *Client) hasPendingInventoryUploadsNATS() (bool, error) {
	if c == nil || c.journal == nil {
		return false, nil
	}
	keys, err := c.journal.KeysWithPrefix(agentNATSInventoryJournalPrefix)
	if err != nil {
		return false, fmt.Errorf("list pending encrypted inventory uploads: %w", err)
	}
	return len(keys) > 0, nil
}

func (c *Client) queueInventoryUploadNATS(pending PendingInventoryUpload) error {
	if c == nil || c.journal == nil {
		return errors.New("encrypted Agent journal is required for durable NATS inventory upload")
	}
	if pending.DeviceID != c.cfg.DeviceID {
		return errors.New("pending inventory upload belongs to a different device")
	}
	if _, err := encodeAgentNATSInventoryUpload(pending); err != nil {
		return err
	}
	key, err := inventoryJournalKey(pending.Category)
	if err != nil {
		return err
	}
	inserted, err := c.journal.PutJSONIfAbsent(key, pending)
	if err != nil {
		return fmt.Errorf("persist pending %s inventory upload: %w", pending.Category, err)
	}
	if !inserted {
		return fmt.Errorf("a pending %s inventory snapshot already exists; it must be acknowledged before replacement", pending.Category)
	}
	return nil
}

func (c *Client) sendInventoryUploadNATS(ctx context.Context, pending PendingInventoryUpload) error {
	if c == nil || ctx == nil {
		return errors.New("Agent NATS inventory client and context are required")
	}
	if err := validatePendingInventoryUpload(pending); err != nil {
		return err
	}
	if pending.DeviceID != c.cfg.DeviceID {
		return errors.New("pending inventory upload device does not match the active Agent")
	}
	if c.inventoryNATSOverride != nil {
		return c.inventoryNATSOverride(ctx, c, pending)
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return errors.New("Agent NATS inventory transport is not ready")
	}
	payload, err := encodeAgentNATSInventoryUpload(pending)
	if err != nil {
		return err
	}
	requestCtx, cancel := context.WithTimeout(ctx, agentNATSInventoryRequestTimeout)
	defer cancel()
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(requestCtx, subject, payload)
	if err != nil {
		return fmt.Errorf("send NATS %s inventory upload %s: %w", pending.Category, pending.MessageID, err)
	}
	ack, err := decodeAgentNATSInventoryUploadAck(response)
	if err != nil {
		return err
	}
	return validateAgentNATSInventoryUploadCorrelation(ack, pending)
}

func (c *Client) flushPendingInventoryUploadsNATS(ctx context.Context) error {
	if c == nil || ctx == nil || c.journal == nil {
		return errors.New("encrypted Agent journal and context are required to flush NATS inventory")
	}
	keys, err := c.journal.KeysWithPrefix(agentNATSInventoryJournalPrefix)
	if err != nil {
		return fmt.Errorf("list pending encrypted inventory snapshots: %w", err)
	}
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		var pending PendingInventoryUpload
		found, err := c.journal.GetJSON(key, &pending)
		if err != nil {
			return fmt.Errorf("load pending inventory upload %q: %w", key, err)
		}
		if !found {
			continue
		}
		expectedKey, err := inventoryJournalKey(pending.Category)
		if err != nil || expectedKey != key {
			return fmt.Errorf("pending inventory journal key %q does not match its category", key)
		}
		if err := c.sendInventoryUploadNATS(ctx, pending); err != nil {
			return err
		}
		if err := c.journal.Delete(key); err != nil {
			return fmt.Errorf("retire acknowledged inventory snapshot %q: %w", key, err)
		}
	}
	return nil
}
