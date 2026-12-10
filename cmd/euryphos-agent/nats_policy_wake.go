package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/nats-io/nats.go"
)

const (
	agentNATSPolicySyncWakeType        = "policy_sync_available"
	agentNATSPolicySyncWakeReceiptType = "policy_sync_received"
)

type agentNATSPolicySyncWakeMessage struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	AssignmentID    string    `json:"assignment_id"`
	DeviceID        string    `json:"device_id"`
	Change          string    `json:"change"`
	CreatedAt       time.Time `json:"created_at"`
}

type agentNATSPolicySyncWakeReceipt struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	DeviceID        string    `json:"device_id"`
	ReceivedAt      time.Time `json:"received_at"`
}

func decodeAgentNATSPolicySyncWake(payload []byte) (agentNATSPolicySyncWakeMessage, error) {
	if len(payload) == 0 || len(payload) > agentNATSWorkMessageMaxBytes {
		return agentNATSPolicySyncWakeMessage{}, errors.New("Agent NATS Policy-sync wake notification is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var message agentNATSPolicySyncWakeMessage
	if err := decoder.Decode(&message); err != nil {
		return agentNATSPolicySyncWakeMessage{}, errors.New("Agent NATS Policy-sync wake notification is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSPolicySyncWakeMessage{}, errors.New("Agent NATS Policy-sync wake notification contains trailing JSON")
	}
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSPolicySyncWakeType ||
		!agentNATSResultUUIDPattern.MatchString(message.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(message.AssignmentID) ||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID) ||
		(message.Change != "assigned" && message.Change != "withdrawn") ||
		message.CreatedAt.IsZero() {
		return agentNATSPolicySyncWakeMessage{}, errors.New("Agent NATS Policy-sync wake notification has invalid version, identity, change, or timestamp")
	}
	return message, nil
}

func encodeAgentNATSPolicySyncWakeReceipt(message agentNATSPolicySyncWakeMessage, receivedAt time.Time) ([]byte, error) {
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSPolicySyncWakeType ||
		!agentNATSResultUUIDPattern.MatchString(message.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(message.AssignmentID) ||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID) ||
		(message.Change != "assigned" && message.Change != "withdrawn") ||
		message.CreatedAt.IsZero() || receivedAt.IsZero() {
		return nil, errors.New("cannot create receipt for invalid Agent NATS Policy-sync wake notification")
	}
	payload, err := json.Marshal(agentNATSPolicySyncWakeReceipt{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type:            agentNATSPolicySyncWakeReceiptType,
		MessageID:       message.MessageID,
		DeviceID:        message.DeviceID,
		ReceivedAt:      receivedAt.UTC(),
	})
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS Policy-sync wake receipt: %w", err)
	}
	if len(payload) == 0 || len(payload) > 4<<10 {
		return nil, errors.New("Agent NATS Policy-sync wake receipt is empty or oversized")
	}
	return payload, nil
}

// receiveNATSPolicySyncWake durably stores a device-scoped wake event before
// acknowledging it and waking the routine cycle to fetch the authoritative snapshot.
func (c *Client) receiveNATSPolicySyncWake(connection *nats.Conn, message *nats.Msg) error {
	if c == nil || c.journal == nil || connection == nil || message == nil {
		return errors.New("Agent NATS Policy-sync wake requires a connection and encrypted journal")
	}
	wake, err := decodeAgentNATSPolicySyncWake(message.Data)
	if err != nil {
		return err
	}
	if !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) || wake.DeviceID != c.cfg.DeviceID {
		return errors.New("Agent NATS Policy-sync wake notification does not belong to this device")
	}
	expectedSubject := "euryphos.v1.devices." + c.cfg.DeviceID + ".work.available"
	if message.Subject != expectedSubject {
		return errors.New("Agent NATS Policy-sync wake notification arrived on an unexpected subject")
	}
	if _, err := c.journal.PutJSONIfAbsent(agentNATSInboxKeyPrefix+wake.MessageID, wake); err != nil {
		return fmt.Errorf("persist encrypted NATS Policy-sync wake %s: %w", wake.MessageID, err)
	}
	receipt, err := encodeAgentNATSPolicySyncWakeReceipt(wake, time.Now().UTC())
	if err != nil {
		return err
	}
	receiptSubject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	if err := connection.Publish(receiptSubject, receipt); err != nil {
		return fmt.Errorf("publish NATS Policy-sync wake receipt %s: %w", wake.MessageID, err)
	}
	if err := connection.FlushTimeout(2 * time.Second); err != nil {
		return fmt.Errorf("confirm NATS Policy-sync wake receipt %s: %w", wake.MessageID, err)
	}
	c.signalNATSWorkAvailable()
	return nil
}
