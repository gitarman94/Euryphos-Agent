package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

const (
	agentNATSWorkAvailableType = "work_available"
	agentNATSWorkReceiptType   = "work_received"
	agentNATSWorkMessageVersion = 1
	agentNATSWorkMessageMaxBytes = 16 << 10
	agentNATSInboxKeyPrefix = "nats_inbox:"
)

type agentNATSWorkAvailableMessage struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	JobID           string    `json:"job_id"`
	DeviceID        string    `json:"device_id"`
	CreatedAt       time.Time `json:"created_at"`
}

type agentNATSWorkReceipt struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	JobID           string    `json:"job_id"`
	DeviceID        string    `json:"device_id"`
	ReceivedAt      time.Time `json:"received_at"`
}

func decodeAgentNATSWorkAvailable(payload []byte) (agentNATSWorkAvailableMessage, error) {
	if len(payload) == 0 || len(payload) > agentNATSWorkMessageMaxBytes {
		return agentNATSWorkAvailableMessage{}, errors.New("NATS work notification is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var message agentNATSWorkAvailableMessage
	if err := decoder.Decode(&message); err != nil {
		return agentNATSWorkAvailableMessage{}, errors.New("NATS work notification is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSWorkAvailableMessage{}, errors.New("NATS work notification contains trailing JSON")
	}
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSWorkAvailableType ||
		!validNATSBootstrapDeviceID(message.MessageID) ||
		!validNATSBootstrapDeviceID(message.JobID) ||
		!validNATSBootstrapDeviceID(message.DeviceID) ||
		message.CreatedAt.IsZero() {
		return agentNATSWorkAvailableMessage{}, errors.New("NATS work notification has an unsupported version or invalid identity")
	}
	return message, nil
}

func encodeAgentNATSWorkReceipt(message agentNATSWorkAvailableMessage, receivedAt time.Time) ([]byte, error) {
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSWorkAvailableType ||
		!validNATSBootstrapDeviceID(message.MessageID) ||
		!validNATSBootstrapDeviceID(message.JobID) ||
		!validNATSBootstrapDeviceID(message.DeviceID) ||
		receivedAt.IsZero() {
		return nil, errors.New("cannot create receipt for invalid NATS work notification")
	}
	return json.Marshal(agentNATSWorkReceipt{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSWorkReceiptType,
		MessageID: message.MessageID,
		JobID: message.JobID,
		DeviceID: message.DeviceID,
		ReceivedAt: receivedAt.UTC(),
	})
}

func (c *Client) signalNATSWorkAvailable() {
	if c == nil || c.natsWorkWake == nil {
		return
	}
	select {
	case c.natsWorkWake <- struct{}{}:
	default:
	}
}

// receiveNATSWorkAvailable durably records the wake-up before acknowledging it.
// SQL remains the authoritative job/claim store; this notification never carries
// an executable job payload or replaces the existing HTTPS claim protocol.
func (c *Client) receiveNATSWorkAvailable(connection *nats.Conn, message *nats.Msg) error {
	if c == nil || c.journal == nil || connection == nil || message == nil {
		return errors.New("Agent NATS inbox, journal, or connection is unavailable")
	}
	work, err := decodeAgentNATSWorkAvailable(message.Data)
	if err != nil {
		return err
	}
	if !validNATSBootstrapDeviceID(c.cfg.DeviceID) || work.DeviceID != c.cfg.DeviceID {
		return errors.New("NATS work notification does not belong to this device")
	}
	workSubject := "euryphos.v1.devices." + c.cfg.DeviceID + ".work.available"
	if message.Subject != workSubject {
		return errors.New("NATS work notification arrived on an unexpected subject")
	}
	key := agentNATSInboxKeyPrefix + work.MessageID
	if _, err := c.journal.PutJSONIfAbsent(key, work); err != nil {
		return fmt.Errorf("persist encrypted NATS inbox message %s: %w", work.MessageID, err)
	}
	receipt, err := encodeAgentNATSWorkReceipt(work, time.Now().UTC())
	if err != nil {
		return err
	}
	receiptSubject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	if err := connection.Publish(receiptSubject, receipt); err != nil {
		return fmt.Errorf("publish NATS work receipt %s: %w", work.MessageID, err)
	}
	if err := connection.FlushTimeout(2 * time.Second); err != nil {
		return fmt.Errorf("confirm NATS work receipt %s: %w", work.MessageID, err)
	}
	c.signalNATSWorkAvailable()
	return nil
}

// natsInboxSnapshot returns the durable notification keys that existed before
// the next authoritative HTTP job poll. New arrivals during the poll are not
// included, so clearing a completed snapshot cannot erase a newer wake-up.
func (c *Client) natsInboxSnapshot() ([]string, error) {
	if c == nil || c.journal == nil {
		return nil, nil
	}
	return c.journal.KeysWithPrefix(agentNATSInboxKeyPrefix)
}

func (c *Client) clearNATSInboxSnapshot(keys []string) error {
	if c == nil || c.journal == nil {
		return nil
	}
	for _, key := range keys {
		if !strings.HasPrefix(key, agentNATSInboxKeyPrefix) {
			return errors.New("refuse to remove an encrypted journal key outside the NATS inbox namespace")
		}
		if err := c.journal.Delete(key); err != nil {
			return fmt.Errorf("clear processed NATS inbox notification: %w", err)
		}
	}
	return nil
}

// sleepAgentContextOrNATSWork keeps the established jittered HTTP check-in
// schedule but lets a durable NATS wake-up trigger an immediate HTTP claim.
func sleepAgentContextOrNATSWork(ctxDone <-chan struct{}, wake <-chan struct{}, delay time.Duration) bool {
	if ctxDone == nil {
		return false
	}
	if delay <= 0 {
		select {
		case <-ctxDone:
			return false
		case <-wake:
			return true
		default:
			return true
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctxDone:
		return false
	case <-wake:
		return true
	case <-timer.C:
		return true
	}
}
