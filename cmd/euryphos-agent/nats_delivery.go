package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

var agentNATSResultUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

const (
	agentNATSWorkAvailableType = "work_available"
	agentNATSWorkReceiptType   = "work_received"
	agentNATSWorkMessageVersion = 1
	agentNATSWorkMessageMaxBytes = 16 << 10
	agentNATSJobResultMaxBytes = 256 << 10
	agentNATSJobResultType = "job_result"
	agentNATSJobResultAckType = "job_result_ack"
	agentNATSJobHeartbeatType = "job_heartbeat"
	agentNATSJobHeartbeatAckType = "job_heartbeat_ack"
	agentNATSJobProgressType = "job_progress"
	agentNATSJobProgressAckType = "job_progress_ack"
	agentNATSJobCancelType = "job_cancel"
	agentNATSJobCancelReceiptType = "job_cancel_received"
	agentNATSJobCancelMaxBytes = 16 << 10
	agentNATSJobCancelMaxReason = 512
	agentNATSJobCancelJournalPrefix = "force_cancel:"
	agentNATSJobProgressMaxBytes = 16 << 10
	agentNATSJobProgressMaxSequence = uint64(1<<63 - 1)
	agentNATSJobProgressMaxMessage = 512
	agentNATSJobProgressTimeout = 5 * time.Second
	agentNATSJobHeartbeatMaxBytes = 16 << 10
	agentNATSJobHeartbeatMaxSequence = uint64(1<<63 - 1)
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

type agentNATSJobResultMessage struct {
	ProtocolVersion int             `json:"protocol_version"`
	Type            string          `json:"type"`
	MessageID       string          `json:"message_id"`
	JobID           string          `json:"job_id"`
	ClaimID         string          `json:"claim_id"`
	DeviceID        string          `json:"device_id"`
	Status          string          `json:"status"`
	Result          json.RawMessage `json:"result"`
	Error           string          `json:"error,omitempty"`
	EmittedAt       time.Time       `json:"emitted_at"`
}

type agentNATSJobResultAck struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	JobID           string `json:"job_id"`
	ClaimID         string `json:"claim_id"`
	DeviceID        string `json:"device_id"`
	Accepted        bool   `json:"accepted"`
	HTTPStatus      int    `json:"http_status"`
	Status          string `json:"status,omitempty"`
	Error           string `json:"error,omitempty"`
}


type agentNATSJobCancelMessage struct {
	ProtocolVersion int `json:"protocol_version"`
	Type string `json:"type"`
	MessageID string `json:"message_id"`
	RequestID string `json:"request_id"`
	JobID string `json:"job_id"`
	DeviceID string `json:"device_id"`
	ClaimID string `json:"claim_id"`
	Reason string `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

type agentNATSJobCancelReceipt struct {
	ProtocolVersion int `json:"protocol_version"`
	Type string `json:"type"`
	MessageID string `json:"message_id"`
	RequestID string `json:"request_id"`
	JobID string `json:"job_id"`
	DeviceID string `json:"device_id"`
	ClaimID string `json:"claim_id"`
	ReceivedAt time.Time `json:"received_at"`
}

type agentNATSJobProgressMessage struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	JobID           string `json:"job_id"`
	ClaimID         string `json:"claim_id"`
	DeviceID        string `json:"device_id"`
	Sequence        uint64 `json:"sequence"`
	Stage           string `json:"stage"`
	Message         string `json:"message"`
}

type agentNATSJobProgressAck struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	JobID           string `json:"job_id"`
	ClaimID         string `json:"claim_id"`
	DeviceID        string `json:"device_id"`
	Sequence        uint64 `json:"sequence"`
	Accepted        bool   `json:"accepted"`
	HTTPStatus      int    `json:"http_status"`
	Status          string `json:"status,omitempty"`
	Error           string `json:"error,omitempty"`
}

type agentNATSJobHeartbeatMessage struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	JobID           string `json:"job_id"`
	ClaimID         string `json:"claim_id"`
	DeviceID        string `json:"device_id"`
	Sequence        uint64 `json:"sequence"`
}

type agentNATSJobHeartbeatAck struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	JobID           string `json:"job_id"`
	ClaimID         string `json:"claim_id"`
	DeviceID        string `json:"device_id"`
	Sequence        uint64 `json:"sequence"`
	Accepted        bool   `json:"accepted"`
	HTTPStatus      int    `json:"http_status"`
	Status          string `json:"status,omitempty"`
	Error           string `json:"error,omitempty"`
}

func newAgentNATSMessageID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate NATS result message ID: %w", err)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return hex.EncodeToString(raw[0:4]) + "-" +
		hex.EncodeToString(raw[4:6]) + "-" +
		hex.EncodeToString(raw[6:8]) + "-" +
		hex.EncodeToString(raw[8:10]) + "-" +
		hex.EncodeToString(raw[10:16]), nil
}

func encodeAgentNATSJobResult(pending *PendingJob, deviceID string, emittedAt time.Time) ([]byte, error) {
	if pending == nil || pending.Phase != "reporting" ||
		!agentNATSResultUUIDPattern.MatchString(pending.ID) ||
		!agentNATSResultUUIDPattern.MatchString(pending.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(pending.NATSResultMessageID) ||
		!agentNATSResultUUIDPattern.MatchString(deviceID) ||
		emittedAt.IsZero() {
		return nil, errors.New("pending NATS job result identity or phase is invalid")
	}
	if pending.Status != "succeeded" && pending.Status != "failed" &&
		pending.Status != "cancelled" && pending.Status != "indeterminate" {
		return nil, errors.New("pending NATS job result is not terminal")
	}
	if len(pending.Error) > 512 {
		return nil, errors.New("pending NATS job result error exceeds 512 characters")
	}
	result, err := json.Marshal(pending.Result)
	if err != nil {
		return nil, fmt.Errorf("encode pending NATS job result body: %w", err)
	}
	if len(result) == 0 {
		result = []byte("{}")
	}
	message, err := json.Marshal(agentNATSJobResultMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobResultType,
		MessageID: pending.NATSResultMessageID,
		JobID: pending.ID,
		ClaimID: pending.ClaimID,
		DeviceID: deviceID,
		Status: pending.Status,
		Result: result,
		Error: pending.Error,
		EmittedAt: emittedAt.UTC(),
	})
	if err != nil {
		return nil, fmt.Errorf("encode NATS job result envelope: %w", err)
	}
	if len(message) == 0 || len(message) > agentNATSJobResultMaxBytes {
		return nil, errors.New("NATS job result envelope is empty or oversized")
	}
	return message, nil
}

func decodeAgentNATSJobResultAck(payload []byte) (agentNATSJobResultAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSWorkMessageMaxBytes {
		return agentNATSJobResultAck{}, errors.New("NATS job result acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSJobResultAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSJobResultAck{}, errors.New("NATS job result acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSJobResultAck{}, errors.New("NATS job result acknowledgement contains trailing JSON")
	}
	if ack.ProtocolVersion != agentNATSWorkMessageVersion || ack.Type != agentNATSJobResultAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return agentNATSJobResultAck{}, errors.New("NATS job result acknowledgement has invalid fields")
	}
	return ack, nil
}

func (c *Client) sendPendingJobResultNATS(ctx context.Context, pending *PendingJob) error {
	if c == nil || c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return errors.New("Agent NATS result transport is not ready")
	}
	if ctx == nil {
		return errors.New("Agent NATS result context is required")
	}
	payload, err := encodeAgentNATSJobResult(pending, c.cfg.DeviceID, time.Now().UTC())
	if err != nil {
		return err
	}
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(ctx, subject, payload)
	if err != nil {
		return fmt.Errorf("send NATS job result %s: %w", pending.NATSResultMessageID, err)
	}
	ack, err := decodeAgentNATSJobResultAck(response)
	if err != nil {
		return err
	}
	if ack.MessageID != pending.NATSResultMessageID || ack.JobID != pending.ID ||
		ack.ClaimID != pending.ClaimID || ack.DeviceID != c.cfg.DeviceID {
		return errors.New("NATS job result acknowledgement correlation does not match the pending claim")
	}
	if !ack.Accepted {
		return &HTTPStatusError{
			StatusCode: ack.HTTPStatus,
			Path: "/api/v1/devices/" + c.cfg.DeviceID + "/jobs/" + pending.ID + "/result",
		}
	}
	return nil
}


func validAgentNATSJobProgressStage(stage string) bool {
	switch stage {
	case "preparing", "executing", "reporting":
		return true
	default:
		return false
	}
}

func newAgentNATSJobProgressMessage(pending *PendingJob, event PendingJobProgress, deviceID string) (agentNATSJobProgressMessage, error) {
	if pending == nil || (pending.Phase != "executing" && pending.Phase != "reporting") ||
		!agentNATSResultUUIDPattern.MatchString(pending.ID) ||
		!agentNATSResultUUIDPattern.MatchString(pending.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(deviceID) ||
		!agentNATSResultUUIDPattern.MatchString(event.MessageID) ||
		event.Sequence == 0 || event.Sequence > agentNATSJobProgressMaxSequence ||
		!validAgentNATSJobProgressStage(event.Stage) ||
		event.Message == "" || strings.TrimSpace(event.Message) != event.Message ||
		len(event.Message) > agentNATSJobProgressMaxMessage ||
		strings.ContainsAny(event.Message, "\r\n") {
		return agentNATSJobProgressMessage{}, errors.New("pending NATS job progress identity, phase, sequence, stage, or message is invalid")
	}
	return agentNATSJobProgressMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobProgressType,
		MessageID: event.MessageID,
		JobID: pending.ID,
		ClaimID: pending.ClaimID,
		DeviceID: deviceID,
		Sequence: event.Sequence,
		Stage: event.Stage,
		Message: event.Message,
	}, nil
}

func encodeAgentNATSJobProgress(message agentNATSJobProgressMessage) ([]byte, error) {
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSJobProgressType ||
		!agentNATSResultUUIDPattern.MatchString(message.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(message.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(message.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID) ||
		message.Sequence == 0 || message.Sequence > agentNATSJobProgressMaxSequence ||
		!validAgentNATSJobProgressStage(message.Stage) ||
		message.Message == "" || strings.TrimSpace(message.Message) != message.Message ||
		len(message.Message) > agentNATSJobProgressMaxMessage ||
		strings.ContainsAny(message.Message, "\r\n") {
		return nil, errors.New("Agent NATS job progress has an unsupported version or invalid identity, sequence, stage, or message")
	}
	payload, err := json.Marshal(message)
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS job progress: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSJobProgressMaxBytes {
		return nil, errors.New("Agent NATS job progress is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSJobProgressAck(payload []byte) (agentNATSJobProgressAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobProgressMaxBytes {
		return agentNATSJobProgressAck{}, errors.New("Agent NATS job progress acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSJobProgressAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSJobProgressAck{}, errors.New("Agent NATS job progress acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSJobProgressAck{}, errors.New("Agent NATS job progress acknowledgement contains trailing JSON")
	}
	if ack.ProtocolVersion != agentNATSWorkMessageVersion ||
		ack.Type != agentNATSJobProgressAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		ack.Sequence == 0 || ack.Sequence > agentNATSJobProgressMaxSequence ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return agentNATSJobProgressAck{}, errors.New("Agent NATS job progress acknowledgement has invalid fields")
	}
	return ack, nil
}

func (c *Client) sendPendingJobProgressNATS(ctx context.Context, pending *PendingJob, event PendingJobProgress) error {
	if c == nil || c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return errors.New("Agent NATS job progress transport is not ready")
	}
	if ctx == nil {
		return errors.New("Agent NATS job progress context is required")
	}
	message, err := newAgentNATSJobProgressMessage(pending, event, c.cfg.DeviceID)
	if err != nil {
		return err
	}
	payload, err := encodeAgentNATSJobProgress(message)
	if err != nil {
		return err
	}
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(ctx, subject, payload)
	if err != nil {
		return fmt.Errorf("send NATS job progress %s: %w", message.MessageID, err)
	}
	ack, err := decodeAgentNATSJobProgressAck(response)
	if err != nil {
		return err
	}
	if ack.MessageID != message.MessageID || ack.JobID != message.JobID ||
		ack.ClaimID != message.ClaimID || ack.DeviceID != message.DeviceID ||
		ack.Sequence != message.Sequence {
		return errors.New("NATS job progress acknowledgement correlation does not match the active claim")
	}
	if !ack.Accepted {
		return &HTTPStatusError{
			StatusCode: ack.HTTPStatus,
			Path: "/api/v1/devices/" + c.cfg.DeviceID + "/jobs/" + pending.ID + "/progress",
		}
	}
	if ack.Status != "progress_recorded" && ack.Status != "duplicate_ignored" {
		return errors.New("NATS job progress acknowledgement has an unsupported status")
	}
	return nil
}

func newAgentNATSJobHeartbeatMessage(pending *PendingJob, deviceID string, sequence uint64) (agentNATSJobHeartbeatMessage, error) {
	if pending == nil || pending.Phase != "executing" ||
		!agentNATSResultUUIDPattern.MatchString(pending.ID) ||
		!agentNATSResultUUIDPattern.MatchString(pending.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(deviceID) ||
		sequence == 0 || sequence > agentNATSJobHeartbeatMaxSequence {
		return agentNATSJobHeartbeatMessage{}, errors.New("pending NATS job heartbeat identity, phase, or sequence is invalid")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return agentNATSJobHeartbeatMessage{}, err
	}
	return agentNATSJobHeartbeatMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobHeartbeatType,
		MessageID: messageID,
		JobID: pending.ID,
		ClaimID: pending.ClaimID,
		DeviceID: deviceID,
		Sequence: sequence,
	}, nil
}

func encodeAgentNATSJobHeartbeat(message agentNATSJobHeartbeatMessage) ([]byte, error) {
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSJobHeartbeatType ||
		!agentNATSResultUUIDPattern.MatchString(message.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(message.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(message.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID) ||
		message.Sequence == 0 || message.Sequence > agentNATSJobHeartbeatMaxSequence {
		return nil, errors.New("NATS job heartbeat has an unsupported version or invalid identity/sequence")
	}
	payload, err := json.Marshal(message)
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS job heartbeat: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSJobHeartbeatMaxBytes {
		return nil, errors.New("Agent NATS job heartbeat is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSJobHeartbeatAck(payload []byte) (agentNATSJobHeartbeatAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobHeartbeatMaxBytes {
		return agentNATSJobHeartbeatAck{}, errors.New("Agent NATS job heartbeat acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSJobHeartbeatAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSJobHeartbeatAck{}, errors.New("Agent NATS job heartbeat acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSJobHeartbeatAck{}, errors.New("Agent NATS job heartbeat acknowledgement contains trailing JSON")
	}
	if ack.ProtocolVersion != agentNATSWorkMessageVersion ||
		ack.Type != agentNATSJobHeartbeatAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		ack.Sequence == 0 || ack.Sequence > agentNATSJobHeartbeatMaxSequence ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return agentNATSJobHeartbeatAck{}, errors.New("Agent NATS job heartbeat acknowledgement has invalid fields")
	}
	return ack, nil
}

func (c *Client) sendJobHeartbeatNATS(ctx context.Context, pending *PendingJob, sequence uint64) error {
	if c == nil || c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return errors.New("Agent NATS job heartbeat transport is not ready")
	}
	if ctx == nil {
		return errors.New("Agent NATS job heartbeat context is required")
	}
	message, err := newAgentNATSJobHeartbeatMessage(pending, c.cfg.DeviceID, sequence)
	if err != nil {
		return err
	}
	payload, err := encodeAgentNATSJobHeartbeat(message)
	if err != nil {
		return err
	}
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(ctx, subject, payload)
	if err != nil {
		return fmt.Errorf("send NATS job heartbeat %s: %w", message.MessageID, err)
	}
	ack, err := decodeAgentNATSJobHeartbeatAck(response)
	if err != nil {
		return err
	}
	if ack.MessageID != message.MessageID || ack.JobID != message.JobID ||
		ack.ClaimID != message.ClaimID || ack.DeviceID != message.DeviceID ||
		ack.Sequence != message.Sequence {
		return errors.New("NATS job heartbeat acknowledgement correlation does not match the active claim")
	}
	if !ack.Accepted {
		return &HTTPStatusError{
			StatusCode: ack.HTTPStatus,
			Path: "/api/v1/devices/" + c.cfg.DeviceID + "/jobs/" + pending.ID + "/result",
		}
	}
	return nil
}

func decodeAgentNATSJobCancelMessage(payload []byte) (agentNATSJobCancelMessage,error) {
	if len(payload)==0||len(payload)>agentNATSJobCancelMaxBytes {
		return agentNATSJobCancelMessage{},errors.New("NATS Force cancel is empty or oversized")
	}
	decoder:=json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var message agentNATSJobCancelMessage
	if err:=decoder.Decode(&message);err!=nil {
		return agentNATSJobCancelMessage{},errors.New("NATS Force cancel is malformed")
	}
	var trailing any
	if err:=decoder.Decode(&trailing);err!=io.EOF {
		return agentNATSJobCancelMessage{},errors.New("NATS Force cancel contains trailing JSON")
	}
	if message.ProtocolVersion!=agentNATSWorkMessageVersion||message.Type!=agentNATSJobCancelType||
		!agentNATSResultUUIDPattern.MatchString(message.MessageID)||
		!agentNATSResultUUIDPattern.MatchString(message.RequestID)||
		!agentNATSResultUUIDPattern.MatchString(message.JobID)||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID)||
		(message.ClaimID!=""&&!agentNATSResultUUIDPattern.MatchString(message.ClaimID))||
		message.Reason==""||strings.TrimSpace(message.Reason)!=message.Reason||
		len(message.Reason)>agentNATSJobCancelMaxReason||strings.ContainsAny(message.Reason,"\r\n")||
		message.CreatedAt.IsZero() {
		return agentNATSJobCancelMessage{},errors.New("NATS Force cancel contains invalid identity, reason or timestamp")
	}
	return message,nil
}

func encodeAgentNATSJobCancelReceipt(message agentNATSJobCancelMessage, receivedAt time.Time) ([]byte,error) {
	if message.ProtocolVersion!=agentNATSWorkMessageVersion||message.Type!=agentNATSJobCancelType||
		!agentNATSResultUUIDPattern.MatchString(message.MessageID)||
		!agentNATSResultUUIDPattern.MatchString(message.RequestID)||
		!agentNATSResultUUIDPattern.MatchString(message.JobID)||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID)||
		(message.ClaimID!=""&&!agentNATSResultUUIDPattern.MatchString(message.ClaimID))||
		receivedAt.IsZero() {
		return nil,errors.New("cannot create receipt for invalid Force cancel")
	}
	return json.Marshal(agentNATSJobCancelReceipt{
		ProtocolVersion:agentNATSWorkMessageVersion,Type:agentNATSJobCancelReceiptType,
		MessageID:message.MessageID,RequestID:message.RequestID,JobID:message.JobID,
		DeviceID:message.DeviceID,ClaimID:message.ClaimID,ReceivedAt:receivedAt.UTC(),
	})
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
		!agentNATSResultUUIDPattern.MatchString(message.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(message.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID) ||
		message.CreatedAt.IsZero() {
		return agentNATSWorkAvailableMessage{}, errors.New("NATS work notification has an unsupported version or invalid identity")
	}
	return message, nil
}

func encodeAgentNATSWorkReceipt(message agentNATSWorkAvailableMessage, receivedAt time.Time) ([]byte, error) {
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSWorkAvailableType ||
		!agentNATSResultUUIDPattern.MatchString(message.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(message.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID) ||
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
func (c *Client) receiveNATSJobCancel(connection *nats.Conn,message *nats.Msg) error {
	if c==nil||c.journal==nil||connection==nil||message==nil {
		return errors.New("Agent Force cancel handler or encrypted journal is unavailable")
	}
	cancelMessage,err:=decodeAgentNATSJobCancelMessage(message.Data)
	if err!=nil{return err}
	if !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID)||cancelMessage.DeviceID!=c.cfg.DeviceID {
		return errors.New("Force cancel does not belong to this device")
	}
	expectedSubject:="euryphos.v1.devices."+c.cfg.DeviceID+".work.cancel"
	if message.Subject!=expectedSubject{return errors.New("Force cancel arrived on an unexpected subject")}
	key:=agentNATSJobCancelJournalPrefix+cancelMessage.RequestID
	if _,err:=c.journal.PutJSONIfAbsent(key,cancelMessage);err!=nil{
		return fmt.Errorf("persist encrypted Force cancel %s before receipt: %w",cancelMessage.RequestID,err)
	}
	// Bind a matching active/pending claim to this request and persist that
	// association before acknowledging receipt. The journal row above remains
	// the durable recovery source if the process exits between the two writes.
	c.jobStateMu.Lock()
	pending:=c.cfg.PendingJob
	matched:=pending!=nil&&pending.ID==cancelMessage.JobID&&pending.ClaimID==cancelMessage.ClaimID
	if matched {
		pending.ForceCancelRequestID=cancelMessage.RequestID
		pending.ForceCancelReason=cancelMessage.Reason
		if err:=c.persistConfig();err!=nil {
			c.jobStateMu.Unlock()
			return fmt.Errorf("persist Force cancel association before receipt: %w",err)
		}
	}
	c.jobStateMu.Unlock()
	if matched { c.cancelActiveJob(cancelMessage.JobID,cancelMessage.ClaimID) }
	receipt,err:=encodeAgentNATSJobCancelReceipt(cancelMessage,time.Now().UTC())
	if err!=nil{return err}
	if err:=connection.Publish("euryphos.v1.devices."+c.cfg.DeviceID+".results",receipt);err!=nil{
		return fmt.Errorf("publish Force cancel durable receipt %s: %w",cancelMessage.RequestID,err)
	}
	if err:=connection.FlushTimeout(2*time.Second);err!=nil{
		return fmt.Errorf("confirm Force cancel durable receipt %s: %w",cancelMessage.RequestID,err)
	}
	return nil
}

func (c *Client) cancelActiveJob(jobID,claimID string) {
	if c==nil{return}
	c.activeJobMu.Lock()
	defer c.activeJobMu.Unlock()
	if c.activeJobID==jobID&&c.activeJobClaimID==claimID&&c.activeJobCancel!=nil {
		c.activeJobCancel()
	}
}

func (c *Client) registerActiveJob(jobID,claimID string,cancel context.CancelFunc) error {
	if c==nil||cancel==nil{return errors.New("active job cancellation identity is required")}
	c.activeJobMu.Lock()
	defer c.activeJobMu.Unlock()
	if c.activeJobCancel!=nil{return errors.New("another Agent job is already active")}
	c.activeJobID,c.activeJobClaimID,c.activeJobCancel=jobID,claimID,cancel
	return nil
}

func (c *Client) unregisterActiveJob(jobID,claimID string) {
	if c==nil{return}
	c.activeJobMu.Lock()
	defer c.activeJobMu.Unlock()
	if c.activeJobID==jobID&&c.activeJobClaimID==claimID {
		c.activeJobID,c.activeJobClaimID,c.activeJobCancel="","",nil
	}
}

func (c *Client) receiveNATSWorkAvailable(connection *nats.Conn, message *nats.Msg) error {
	if c == nil || c.journal == nil || connection == nil || message == nil {
		return errors.New("Agent NATS inbox, journal, or connection is unavailable")
	}
	work, err := decodeAgentNATSWorkAvailable(message.Data)
	if err != nil {
		return err
	}
	if !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) || work.DeviceID != c.cfg.DeviceID {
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
