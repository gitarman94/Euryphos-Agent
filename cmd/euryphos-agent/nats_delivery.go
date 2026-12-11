package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)
var agentNATSResultUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

const (
	agentNATSWorkAvailableType = "work_available"
	agentNATSWorkReceiptType   = "work_received"
	agentNATSWorkReceiptAckType = "work_received_ack"
	agentNATSWorkMessageVersion = 1
	agentNATSWorkMessageMaxBytes = 16 << 10
	agentNATSJobResultMaxBytes = 256 << 10
	agentNATSJobResultType = "job_result"
	agentNATSJobResultAckType = "job_result_ack"
	agentNATSJobHeartbeatType = "job_heartbeat"
	agentNATSJobHeartbeatAckType = "job_heartbeat_ack"
	agentNATSDeviceHeartbeatType = "device_heartbeat"
	agentNATSDeviceHeartbeatAckType = "device_heartbeat_ack"
	agentNATSJobAcceptanceType = "job_acceptance"
	agentNATSJobAcceptanceAckType = "job_acceptance_ack"
	agentNATSJobAcceptanceMaxBytes = 4 << 10
	agentNATSDeviceHeartbeatMaxBytes = 16 << 10
	agentNATSDeviceHostnameMaxBytes = 255
	agentNATSDeviceOSFamilyMaxBytes = 32
	agentNATSDeviceOSVersionMaxBytes = 512
	agentNATSJobProgressType = "job_progress"
	agentNATSJobProgressAckType = "job_progress_ack"
	agentNATSJobForceCancelType = "job_force_cancel"
	agentNATSJobForceCancelResultType = "job_force_cancel_result"
	agentNATSJobForceCancelAckType = "job_force_cancel_ack"
	agentNATSJobForceCancelMaxBytes = 16 << 10
	agentNATSJobForceCancelMaxReason = 512
	agentNATSJobForceCancelMaxDetail = 512
	agentNATSJobProgressMaxBytes = 16 << 10
	agentNATSJobProgressMaxSequence = uint64(1<<63 - 1)
	agentNATSJobProgressMaxMessage = 512
	agentNATSJobProgressTimeout = 5 * time.Second
	agentNATSJobHeartbeatMaxBytes = 16 << 10
	agentNATSJobHeartbeatMaxSequence = uint64(1<<63 - 1)
	agentNATSInboxKeyPrefix = "nats_inbox:"
	agentNATSForceCancelKeyPrefix = "force_cancel:"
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

type agentNATSWorkReceiptAck struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	JobID           string `json:"job_id"`
	DeviceID        string `json:"device_id"`
	Accepted        bool   `json:"accepted"`
	Status          string `json:"status"`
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


type agentNATSJobForceCancelMessage struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	RequestID       string    `json:"request_id"`
	JobID           string    `json:"job_id"`
	ClaimID         string    `json:"claim_id"`
	DeviceID        string    `json:"device_id"`
	Reason          string    `json:"reason"`
	RequestedAt     time.Time `json:"requested_at"`
}

type agentNATSJobForceCancelResultMessage struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	RequestID       string    `json:"request_id"`
	JobID           string    `json:"job_id"`
	ClaimID         string    `json:"claim_id"`
	DeviceID        string    `json:"device_id"`
	Outcome         string    `json:"outcome"`
	Detail          string    `json:"detail"`
	ReportedAt      time.Time `json:"reported_at"`
}

type agentNATSJobForceCancelAck struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	RequestID       string `json:"request_id"`
	JobID           string `json:"job_id"`
	ClaimID         string `json:"claim_id"`
	DeviceID        string `json:"device_id"`
	Accepted        bool   `json:"accepted"`
	HTTPStatus      int    `json:"http_status"`
	Status          string `json:"status,omitempty"`
	Error           string `json:"error,omitempty"`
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

type agentNATSDeviceHeartbeatMessage struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	DeviceID        string    `json:"device_id"`
	Hostname        string    `json:"hostname"`
	OSFamily        string    `json:"os_family"`
	OSVersion       string    `json:"os_version"`
	ReportedAt      time.Time `json:"reported_at"`
}

type agentNATSDeviceHeartbeatAck struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	DeviceID        string    `json:"device_id"`
	Accepted        bool      `json:"accepted"`
	HTTPStatus      int       `json:"http_status"`
	Status          string    `json:"status,omitempty"`
	Error           string    `json:"error,omitempty"`
	ServerTime      time.Time `json:"server_time"`
}

type agentNATSJobAcceptanceMessage struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	DeviceID        string `json:"device_id"`
	JobID           string `json:"job_id"`
	ClaimID         string `json:"claim_id"`
	AcceptanceID    string `json:"acceptance_id"`
	AcceptedAt      string `json:"accepted_at"`
}

type agentNATSJobAcceptanceAck struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	DeviceID        string `json:"device_id"`
	JobID           string `json:"job_id"`
	ClaimID         string `json:"claim_id"`
	AcceptanceID    string `json:"acceptance_id"`
	AcceptedAt      string `json:"accepted_at"`
	Accepted        bool   `json:"accepted"`
	HTTPStatus      int    `json:"http_status"`
	Status          string `json:"status,omitempty"`
	Error           string `json:"error,omitempty"`
}

// newAgentNATSMessageID creates a unique identifier for an Agent NATS message.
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

// encodeAgentNATSJobResult validates and encodes a job result for NATS delivery.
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

// decodeAgentNATSJobResultAck decodes a validated NATS job result acknowledgement.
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

// sendPendingJobResultNATS publishes a pending job result and waits for its acknowledgement.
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



const (
	agentNATSJobStartedType             = "job_started"
	agentNATSJobStartedAckType          = "job_started_ack"
	agentNATSJobStartedMaxBytes         = 4 << 10
	agentNATSJobStartedRequestTimeout   = 5 * time.Second
	agentNATSJobClaimRequestType         = "job_claim_request"
	agentNATSJobClaimAckType             = "job_claim_ack"
	agentNATSJobClaimMaxBytes            = 256 << 10
	agentNATSJobClaimRequestTimeout      = 5 * time.Second
	agentNATSJobClaimResolutionRequestType = "job_claim_resolution_request"
	agentNATSJobClaimResolutionAckType = "job_claim_resolution_ack"
	agentNATSJobClaimResolutionMaxBytes = 4 << 10
	agentNATSJobClaimResolutionTimeout = 5 * time.Second
)

type agentNATSJobStartedMessage struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	JobID           string    `json:"job_id"`
	ClaimID         string    `json:"claim_id"`
	DeviceID        string    `json:"device_id"`
	StartedAt       time.Time `json:"started_at"`
}

type agentNATSJobStartedAck struct {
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
type agentNATSJobClaimRequest struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	DeviceID        string    `json:"device_id"`
	RequestedAt     time.Time `json:"requested_at"`
}

type agentNATSClaimedJob struct {
	ID      string         `json:"id"`
	Action  string         `json:"action"`
	ClaimID string         `json:"claim_id"`
	Attempt int            `json:"attempt"`
	Payload map[string]any `json:"payload"`
}

type agentNATSJobClaimAck struct {
	ProtocolVersion int                  `json:"protocol_version"`
	Type            string               `json:"type"`
	MessageID       string               `json:"message_id"`
	DeviceID        string               `json:"device_id"`
	Accepted        bool                 `json:"accepted"`
	HTTPStatus      int                  `json:"http_status"`
	Status          string               `json:"status,omitempty"`
	Error           string               `json:"error,omitempty"`
	Job             *agentNATSClaimedJob `json:"job"`
}



func validateAgentNATSJobStarted(message agentNATSJobStartedMessage) error {
	if message.ProtocolVersion != agentNATSWorkMessageVersion || message.Type != agentNATSJobStartedType {
		return errors.New("Agent NATS Job-start protocol version or type is unsupported")
	}
	if !agentNATSResultUUIDPattern.MatchString(message.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(message.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(message.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID) ||
		message.StartedAt.IsZero() {
		return errors.New("Agent NATS Job-start message identity or timestamp is invalid")
	}
	return nil
}

func encodeAgentNATSJobStarted(pending *PendingJob, deviceID string, startedAt time.Time) ([]byte, error) {
	if pending == nil || pending.Phase != "starting" ||
		!agentNATSResultUUIDPattern.MatchString(pending.ID) ||
		!agentNATSResultUUIDPattern.MatchString(pending.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(pending.NATSStartMessageID) ||
		!agentNATSResultUUIDPattern.MatchString(deviceID) || startedAt.IsZero() {
		return nil, errors.New("pending Agent NATS Job-start identity or phase is invalid")
	}
	message, err := json.Marshal(agentNATSJobStartedMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type:            agentNATSJobStartedType,
		MessageID:       pending.NATSStartMessageID,
		JobID:           pending.ID,
		ClaimID:         pending.ClaimID,
		DeviceID:        deviceID,
		StartedAt:       startedAt.UTC(),
	})
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS Job-start message: %w", err)
	}
	if len(message) == 0 || len(message) > agentNATSJobStartedMaxBytes {
		return nil, errors.New("Agent NATS Job-start message is empty or oversized")
	}
	return message, nil
}

func decodeAgentNATSJobStartedAck(payload []byte) (agentNATSJobStartedAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobStartedMaxBytes {
		return agentNATSJobStartedAck{}, errors.New("Agent NATS Job-start acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSJobStartedAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSJobStartedAck{}, errors.New("Agent NATS Job-start acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSJobStartedAck{}, errors.New("Agent NATS Job-start acknowledgement contains trailing JSON")
	}
	if ack.ProtocolVersion != agentNATSWorkMessageVersion || ack.Type != agentNATSJobStartedAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return agentNATSJobStartedAck{}, errors.New("Agent NATS Job-start acknowledgement contains invalid fields")
	}
	if ack.Accepted && ack.Status != "recorded" && ack.Status != "heartbeat_recorded" {
		return agentNATSJobStartedAck{}, errors.New("Agent NATS Job-start acknowledgement has an unsupported success status")
	}
	if len(ack.Error) > 512 {
		return agentNATSJobStartedAck{}, errors.New("Agent NATS Job-start acknowledgement error is oversized")
	}
	return ack, nil
}


func validateAgentNATSJobStartedAck(ack agentNATSJobStartedAck, pending *PendingJob, deviceID string) error {
	if pending == nil || !agentNATSResultUUIDPattern.MatchString(deviceID) ||
		ack.MessageID != pending.NATSStartMessageID || ack.JobID != pending.ID ||
		ack.ClaimID != pending.ClaimID || ack.DeviceID != deviceID {
		return errors.New("NATS Job-start acknowledgement correlation does not match the pending claim")
	}
	if !ack.Accepted {
		return &HTTPStatusError{
			StatusCode: ack.HTTPStatus,
			Path:       "/api/v1/devices/" + deviceID + "/jobs/" + pending.ID + "/result",
			Code:       ack.Error,
		}
	}
	return nil
}

// ensureNATSStartMessageID persists one stable request ID before a Job-start
// request can reach the broker. A lost reply can then be retried idempotently.
func (c *Client) ensureNATSStartMessageID(pending *PendingJob) error {
	if c == nil || pending == nil || pending.Phase != "starting" ||
		!agentNATSResultUUIDPattern.MatchString(pending.ID) ||
		!agentNATSResultUUIDPattern.MatchString(pending.ClaimID) {
		return errors.New("Agent Job-start journal identity or phase is invalid")
	}
	if c.cfg.PendingJob == nil || c.cfg.PendingJob.ID != pending.ID || c.cfg.PendingJob.ClaimID != pending.ClaimID {
		return errors.New("Agent Job-start journal does not match the active pending claim")
	}
	if pending.NATSStartMessageID != "" {
		if !agentNATSResultUUIDPattern.MatchString(pending.NATSStartMessageID) {
			return errors.New("Agent Job-start message ID is invalid")
		}
		return nil
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return err
	}
	pending.NATSStartMessageID = messageID
	if err := c.persistConfig(); err != nil {
		pending.NATSStartMessageID = ""
		return fmt.Errorf("persist stable NATS Job-start message ID: %w", err)
	}
	return nil
}

// acknowledgeJobStart sends the durable start receipt over NATS. The override
// exists only for unit tests; production does not fall back to HTTPS.
func (c *Client) acknowledgeJobStart(ctx context.Context, pending *PendingJob) error {
	if err := c.ensureNATSStartMessageID(pending); err != nil {
		return err
	}
	if c.jobStartedNATSOverride != nil {
		return c.jobStartedNATSOverride(ctx, c, pending)
	}
	return c.sendJobStartedNATS(ctx, pending)
}

func (c *Client) sendJobStartedNATS(ctx context.Context, pending *PendingJob) error {
	if c == nil || ctx == nil {
		return errors.New("Agent NATS Job-start client and context are required")
	}
	if err := c.ensureNATSStartMessageID(pending); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return errors.New("Agent NATS Job-start transport is not ready")
	}
	payload, err := encodeAgentNATSJobStarted(pending, c.cfg.DeviceID, time.Now().UTC())
	if err != nil {
		return err
	}
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	requestCtx, cancel := context.WithTimeout(ctx, agentNATSJobStartedRequestTimeout)
	defer cancel()
	response, err := c.natsRuntime.Request(requestCtx, subject, payload)
	if err != nil {
		return fmt.Errorf("send NATS Job-start acknowledgement %s: %w", pending.NATSStartMessageID, err)
	}
	ack, err := decodeAgentNATSJobStartedAck(response)
	if err != nil {
		return err
	}
	return validateAgentNATSJobStartedAck(ack, pending, c.cfg.DeviceID)
}


func validateAgentNATSJobClaimRequest(request agentNATSJobClaimRequest) error {
	if request.ProtocolVersion != agentNATSWorkMessageVersion || request.Type != agentNATSJobClaimRequestType ||
		!agentNATSResultUUIDPattern.MatchString(request.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(request.DeviceID) || request.RequestedAt.IsZero() {
		return errors.New("Agent NATS Job claim request has an unsupported version or invalid identity")
	}
	return nil
}

func encodeAgentNATSJobClaimRequest(request agentNATSJobClaimRequest) ([]byte, error) {
	if err := validateAgentNATSJobClaimRequest(request); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS Job claim request: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSJobClaimMaxBytes {
		return nil, errors.New("Agent NATS Job claim request is empty or oversized")
	}
	return payload, nil
}

// decodeAgentNATSJobClaimRequest decodes a strict NATS Job claim request envelope.
func decodeAgentNATSJobClaimRequest(payload []byte) (agentNATSJobClaimRequest, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobClaimMaxBytes {
		return agentNATSJobClaimRequest{}, errors.New("Agent NATS Job claim request is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request agentNATSJobClaimRequest
	if err := decoder.Decode(&request); err != nil {
		return agentNATSJobClaimRequest{}, errors.New("Agent NATS Job claim request is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSJobClaimRequest{}, errors.New("Agent NATS Job claim request contains trailing JSON")
	}
	if err := validateAgentNATSJobClaimRequest(request); err != nil {
		return agentNATSJobClaimRequest{}, err
	}
	return request, nil
}

func decodeAgentNATSJobClaimAck(payload []byte) (agentNATSJobClaimAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobClaimMaxBytes {
		return agentNATSJobClaimAck{}, errors.New("Agent NATS Job claim acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSJobClaimAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSJobClaimAck{}, errors.New("Agent NATS Job claim acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSJobClaimAck{}, errors.New("Agent NATS Job claim acknowledgement contains trailing JSON")
	}
	if ack.ProtocolVersion != agentNATSWorkMessageVersion || ack.Type != agentNATSJobClaimAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return agentNATSJobClaimAck{}, errors.New("Agent NATS Job claim acknowledgement has invalid identity or status")
	}
	if ack.Accepted {
		if ack.Error != "" || (ack.Status != "claimed" && ack.Status != "empty") ||
			((ack.Status == "empty") != (ack.Job == nil)) {
			return agentNATSJobClaimAck{}, errors.New("Agent NATS Job claim acknowledgement has inconsistent result fields")
		}
		if ack.Job != nil {
			if !agentNATSResultUUIDPattern.MatchString(ack.Job.ID) ||
				!agentNATSResultUUIDPattern.MatchString(ack.Job.ClaimID) ||
				ack.Job.Action == "" || len(ack.Job.Action) > 128 ||
				ack.Job.Attempt < 1 || ack.Job.Payload == nil {
				return agentNATSJobClaimAck{}, errors.New("Agent NATS Job claim acknowledgement contains an invalid Job")
			}
		}
	} else if ack.Job != nil || ack.Status != "" || ack.Error == "" || len(ack.Error) > 128 {
		return agentNATSJobClaimAck{}, errors.New("Agent NATS Job claim rejection contains invalid fields")
	}
	return ack, nil
}

func validateAgentNATSJobClaimCorrelation(ack agentNATSJobClaimAck, messageID, deviceID string) error {
	if ack.MessageID != messageID || ack.DeviceID != deviceID {
		return errors.New("Agent NATS Job claim acknowledgement correlation does not match the request")
	}
	return nil
}

// ensureNATSClaimRequestID persists one request ID before a claim can be sent.
// A lost reply therefore replays the same authoritative SQL claim.
func (c *Client) ensureNATSClaimRequestID() error {
	if c == nil || !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) || c.cfg.PendingJob != nil {
		return errors.New("Agent NATS Job claim requires a valid device and no pending Job")
	}
	if c.cfg.NATSClaimRequestID != "" {
		if !agentNATSResultUUIDPattern.MatchString(c.cfg.NATSClaimRequestID) {
			return errors.New("persisted NATS Job claim request ID is invalid")
		}
		return nil
	}
	requestID, err := newAgentNATSMessageID()
	if err != nil {
		return err
	}
	c.cfg.NATSClaimRequestID = requestID
	if err := c.persistConfig(); err != nil {
		c.cfg.NATSClaimRequestID = ""
		return fmt.Errorf("persist stable NATS Job claim request ID: %w", err)
	}
	return nil
}

func (c *Client) clearNATSClaimRequestID() error {
	if c == nil || c.cfg.NATSClaimRequestID == "" {
		return nil
	}
	previous := c.cfg.NATSClaimRequestID
	c.cfg.NATSClaimRequestID = ""
	if err := c.persistConfig(); err != nil {
		c.cfg.NATSClaimRequestID = previous
		return fmt.Errorf("persist cleared NATS Job claim request ID: %w", err)
	}
	return nil
}

// claimNextJobNATS obtains the authoritative claim over the authenticated
// per-device results subject. There is intentionally no HTTPS fallback.
func (c *Client) claimNextJobNATS(ctx context.Context) (*PendingJob, error) {
	if c == nil || ctx == nil {
		return nil, errors.New("Agent NATS Job claim client and context are required")
	}
	if c.jobClaimNATSOverride != nil {
		return c.jobClaimNATSOverride(ctx, c)
	}
	if err := c.ensureNATSClaimRequestID(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return nil, errors.New("Agent NATS Job claim transport is not ready")
	}
	request := agentNATSJobClaimRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobClaimRequestType,
		MessageID: c.cfg.NATSClaimRequestID,
		DeviceID: c.cfg.DeviceID,
		RequestedAt: time.Now().UTC(),
	}
	payload, err := encodeAgentNATSJobClaimRequest(request)
	if err != nil {
		return nil, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, agentNATSJobClaimRequestTimeout)
	defer cancel()
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(requestCtx, subject, payload)
	if err != nil {
		return nil, fmt.Errorf("request NATS Job claim %s: %w", request.MessageID, err)
	}
	ack, err := decodeAgentNATSJobClaimAck(response)
	if err != nil {
		return nil, err
	}
	if err := validateAgentNATSJobClaimCorrelation(ack, request.MessageID, request.DeviceID); err != nil {
		return nil, err
	}
	if !ack.Accepted {
		if ack.Error == "claim_request_expired" {
			if err := c.clearNATSClaimRequestID(); err != nil {
				return nil, err
			}
			return nil, nil
		}
		return nil, &HTTPStatusError{
			StatusCode: ack.HTTPStatus,
			Path: "/api/v1/devices/" + c.cfg.DeviceID + "/jobs/claim",
			Code: ack.Error,
		}
	}
	if ack.Status == "empty" {
		if err := c.clearNATSClaimRequestID(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	return &PendingJob{
		ID: ack.Job.ID, ClaimID: ack.Job.ClaimID, Action: ack.Job.Action,
		Attempt: ack.Job.Attempt, Payload: ack.Job.Payload, Phase: "received",
	}, nil
}

// validateAgentNATSJobForceCancelMessage validates a received NATS Force Cancel message.
func validateAgentNATSJobForceCancelMessage(message agentNATSJobForceCancelMessage) error {
	if message.ProtocolVersion != agentNATSWorkMessageVersion {
		return errors.New("Agent NATS Force cancel protocol version is unsupported")
	}
	if message.Type != agentNATSJobForceCancelType {
		return errors.New("Agent NATS Force cancel message type is invalid")
	}
	if !agentNATSResultUUIDPattern.MatchString(message.MessageID) {
		return errors.New("Agent NATS Force cancel message ID is invalid")
	}
	if !agentNATSResultUUIDPattern.MatchString(message.RequestID) {
		return errors.New("Agent NATS Force cancel request ID is invalid")
	}
	if !agentNATSResultUUIDPattern.MatchString(message.JobID) {
		return errors.New("Agent NATS Force cancel job ID is invalid")
	}
	if message.ClaimID != "" && !agentNATSResultUUIDPattern.MatchString(message.ClaimID) {
		return errors.New("Agent NATS Force cancel claim ID is invalid")
	}
	if !agentNATSResultUUIDPattern.MatchString(message.DeviceID) {
		return errors.New("Agent NATS Force cancel device ID is invalid")
	}
	if message.RequestedAt.IsZero() {
		return errors.New("Agent NATS Force cancel request timestamp is missing")
	}
	if len(message.Reason) > agentNATSJobForceCancelMaxReason {
		return errors.New("Agent NATS Force cancel reason is oversized")
	}
	if strings.TrimSpace(message.Reason) != message.Reason || strings.ContainsAny(message.Reason, "\r\n") {
		return errors.New("Agent NATS Force cancel reason is not normalized")
	}
	return nil
}

// encodeAgentNATSJobForceCancelMessage encodes a validated NATS Force Cancel message.
func encodeAgentNATSJobForceCancelMessage(message agentNATSJobForceCancelMessage)([]byte,error){
	if err:=validateAgentNATSJobForceCancelMessage(message);err!=nil{return nil,err}
	payload,err:=json.Marshal(message);if err!=nil{return nil,fmt.Errorf("encode Agent NATS Force cancel message: %w",err)}
	if len(payload)==0||len(payload)>agentNATSJobForceCancelMaxBytes{return nil,errors.New("Agent NATS Force cancel message is empty or oversized")}
	return payload,nil
}

// decodeAgentNATSJobForceCancelMessage decodes and validates a NATS Force Cancel message.
func decodeAgentNATSJobForceCancelMessage(payload []byte)(agentNATSJobForceCancelMessage,error){
	if len(payload)==0||len(payload)>agentNATSJobForceCancelMaxBytes{return agentNATSJobForceCancelMessage{},errors.New("Agent NATS Force cancel message is empty or oversized")}
	decoder:=json.NewDecoder(bytes.NewReader(payload));decoder.DisallowUnknownFields()
	var message agentNATSJobForceCancelMessage
	if err:=decoder.Decode(&message);err!=nil{return agentNATSJobForceCancelMessage{},errors.New("Agent NATS Force cancel message is malformed")}
	var trailing any;if err:=decoder.Decode(&trailing);err!=io.EOF{return agentNATSJobForceCancelMessage{},errors.New("Agent NATS Force cancel message contains trailing JSON")}
	if err:=validateAgentNATSJobForceCancelMessage(message);err!=nil{return agentNATSJobForceCancelMessage{},err}
	return message,nil
}

// validateAgentNATSJobForceCancelResult validates a Force Cancel outcome before publication.
func validateAgentNATSJobForceCancelResult(result agentNATSJobForceCancelResultMessage)error{
	if result.ProtocolVersion!=agentNATSWorkMessageVersion||result.Type!=agentNATSJobForceCancelResultType||
		!agentNATSResultUUIDPattern.MatchString(result.MessageID)||!agentNATSResultUUIDPattern.MatchString(result.RequestID)||
		!agentNATSResultUUIDPattern.MatchString(result.JobID)||(result.ClaimID!=""&&!agentNATSResultUUIDPattern.MatchString(result.ClaimID))||
		!agentNATSResultUUIDPattern.MatchString(result.DeviceID)||
		(result.Outcome!="stopped"&&result.Outcome!="already_completed"&&result.Outcome!="failed")||
		len(result.Detail)>agentNATSJobForceCancelMaxDetail||strings.TrimSpace(result.Detail)!=result.Detail||
		strings.ContainsAny(result.Detail,"\r\n")||result.ReportedAt.IsZero(){
		return errors.New("Agent NATS Force cancel result contains an unsupported version or invalid identity/outcome")
	}
	return nil
}

// encodeAgentNATSJobForceCancelResult encodes a validated Force Cancel outcome.
func encodeAgentNATSJobForceCancelResult(result agentNATSJobForceCancelResultMessage)([]byte,error){
	if err:=validateAgentNATSJobForceCancelResult(result);err!=nil{return nil,err}
	payload,err:=json.Marshal(result);if err!=nil{return nil,fmt.Errorf("encode Agent NATS Force cancel result: %w",err)}
	if len(payload)==0||len(payload)>agentNATSJobForceCancelMaxBytes{return nil,errors.New("Agent NATS Force cancel result is empty or oversized")}
	return payload,nil
}

// decodeAgentNATSJobForceCancelAck decodes a validated Force Cancel acknowledgement.
func decodeAgentNATSJobForceCancelAck(payload []byte)(agentNATSJobForceCancelAck,error){
	if len(payload)==0||len(payload)>agentNATSJobForceCancelMaxBytes{return agentNATSJobForceCancelAck{},errors.New("Agent NATS Force cancel acknowledgement is empty or oversized")}
	decoder:=json.NewDecoder(bytes.NewReader(payload));decoder.DisallowUnknownFields()
	var ack agentNATSJobForceCancelAck
	if err:=decoder.Decode(&ack);err!=nil{return agentNATSJobForceCancelAck{},errors.New("Agent NATS Force cancel acknowledgement is malformed")}
	var trailing any;if err:=decoder.Decode(&trailing);err!=io.EOF{return agentNATSJobForceCancelAck{},errors.New("Agent NATS Force cancel acknowledgement contains trailing JSON")}
	if ack.ProtocolVersion!=agentNATSWorkMessageVersion||ack.Type!=agentNATSJobForceCancelAckType||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID)||!agentNATSResultUUIDPattern.MatchString(ack.RequestID)||
		!agentNATSResultUUIDPattern.MatchString(ack.JobID)||(ack.ClaimID!=""&&!agentNATSResultUUIDPattern.MatchString(ack.ClaimID))||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID)||ack.HTTPStatus<100||ack.HTTPStatus>599||
		ack.Accepted!=(ack.HTTPStatus>=200&&ack.HTTPStatus<300){
		return agentNATSJobForceCancelAck{},errors.New("Agent NATS Force cancel acknowledgement has invalid fields")
	}
	return ack,nil
}

// sendJobForceCancelResultNATS publishes a Force Cancel outcome and waits for acknowledgement.
func (c *Client) sendJobForceCancelResultNATS(ctx context.Context,result agentNATSJobForceCancelResultMessage)error{
	if c==nil||c.natsRuntime==nil||!c.natsRuntime.Ready(){return errors.New("Agent Force cancel NATS session is unavailable")}
	payload,err:=encodeAgentNATSJobForceCancelResult(result);if err!=nil{return err}
	subject:="euryphos.v1.devices."+c.cfg.DeviceID+".results"
	response,err:=c.natsRuntime.Request(ctx,subject,payload);if err!=nil{return fmt.Errorf("submit Force cancel outcome over NATS: %w",err)}
	ack,err:=decodeAgentNATSJobForceCancelAck(response);if err!=nil{return err}
	if ack.MessageID!=result.MessageID||ack.RequestID!=result.RequestID||ack.JobID!=result.JobID||
		ack.ClaimID!=result.ClaimID||ack.DeviceID!=result.DeviceID{
		return errors.New("Force cancel acknowledgement correlation does not match the request")
	}
	if !ack.Accepted {
		return fmt.Errorf("NATS Server rejected Force cancel outcome with status %d", ack.HTTPStatus)
	}
	if ack.Status!="requested"&&ack.Status!="completed"&&ack.Status!="completed_with_errors"&&ack.Status!="already_recorded"{
		return errors.New("Force cancel acknowledgement has unsupported status")
	}
	return nil
}

// validAgentNATSJobProgressStage reports whether a job progress stage is supported.
func validAgentNATSJobProgressStage(stage string) bool {
	switch stage {
	case "preparing", "executing", "reporting":
		return true
	default:
		return false
	}
}

// newAgentNATSJobProgressMessage builds a progress message for the pending job.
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

// encodeAgentNATSJobProgress validates and encodes a NATS job progress message.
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

// decodeAgentNATSJobProgressAck decodes a validated NATS progress acknowledgement.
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

// sendPendingJobProgressNATS publishes pending job progress and waits for acknowledgement.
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

// newAgentNATSJobAcceptanceMessage builds the NATS envelope around an already-persisted acceptance receipt.
func newAgentNATSJobAcceptanceMessage(pending *PendingJob, deviceID string) (agentNATSJobAcceptanceMessage, error) {
	if pending == nil || !agentNATSResultUUIDPattern.MatchString(pending.ID) ||
		!agentNATSResultUUIDPattern.MatchString(pending.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(deviceID) ||
		pending.AcceptanceID == "" || pending.AcceptedAt == "" {
		return agentNATSJobAcceptanceMessage{}, errors.New("pending NATS Job acceptance identity is incomplete")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return agentNATSJobAcceptanceMessage{}, err
	}
	message := agentNATSJobAcceptanceMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobAcceptanceType,
		MessageID: messageID,
		DeviceID: deviceID,
		JobID: pending.ID,
		ClaimID: pending.ClaimID,
		AcceptanceID: pending.AcceptanceID,
		AcceptedAt: pending.AcceptedAt,
	}
	if _, err := encodeAgentNATSJobAcceptance(message); err != nil {
		return agentNATSJobAcceptanceMessage{}, err
	}
	return message, nil
}

// encodeAgentNATSJobAcceptance validates and encodes the durable acceptance receipt.
func encodeAgentNATSJobAcceptance(message agentNATSJobAcceptanceMessage) ([]byte, error) {
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSJobAcceptanceType ||
		!agentNATSResultUUIDPattern.MatchString(message.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID) ||
		!agentNATSResultUUIDPattern.MatchString(message.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(message.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(message.AcceptanceID) {
		return nil, errors.New("Agent NATS Job acceptance has an unsupported version or invalid identity")
	}
	acceptedAt, err := time.Parse(time.RFC3339Nano, message.AcceptedAt)
	if err != nil || acceptedAt.IsZero() ||
		acceptedAt.UTC().Format(time.RFC3339Nano) != message.AcceptedAt {
		return nil, errors.New("Agent NATS Job acceptance timestamp is invalid or non-canonical")
	}
	payload, err := json.Marshal(message)
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS Job acceptance: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSJobAcceptanceMaxBytes {
		return nil, errors.New("Agent NATS Job acceptance is empty or oversized")
	}
	return payload, nil
}

// decodeAgentNATSJobAcceptanceAck strictly decodes the Server's correlated acceptance receipt.
func decodeAgentNATSJobAcceptanceAck(payload []byte) (agentNATSJobAcceptanceAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobAcceptanceMaxBytes {
		return agentNATSJobAcceptanceAck{}, errors.New("Agent NATS Job acceptance acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSJobAcceptanceAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSJobAcceptanceAck{}, errors.New("Agent NATS Job acceptance acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSJobAcceptanceAck{}, errors.New("Agent NATS Job acceptance acknowledgement contains trailing JSON")
	}
	if ack.ProtocolVersion != agentNATSWorkMessageVersion ||
		ack.Type != agentNATSJobAcceptanceAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.AcceptanceID) ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return agentNATSJobAcceptanceAck{}, errors.New("Agent NATS Job acceptance acknowledgement has invalid identity or status")
	}
	acceptedAt, err := time.Parse(time.RFC3339Nano, ack.AcceptedAt)
	if err != nil || acceptedAt.IsZero() ||
		acceptedAt.UTC().Format(time.RFC3339Nano) != ack.AcceptedAt {
		return agentNATSJobAcceptanceAck{}, errors.New("Agent NATS Job acceptance acknowledgement timestamp is invalid")
	}
	return ack, nil
}

// sendJobAcceptanceNATS submits the Agent's durable acceptance receipt and requires a correlated Server ACK.
func (c *Client) sendJobAcceptanceNATS(ctx context.Context, pending *PendingJob) error {
	if c == nil || c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return errors.New("Agent NATS durable Job acceptance transport is not ready")
	}
	if ctx == nil {
		return errors.New("Agent NATS durable Job acceptance context is required")
	}
	message, err := newAgentNATSJobAcceptanceMessage(pending, c.cfg.DeviceID)
	if err != nil {
		return err
	}
	payload, err := encodeAgentNATSJobAcceptance(message)
	if err != nil {
		return err
	}
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(ctx, subject, payload)
	if err != nil {
		return fmt.Errorf("send NATS durable Job acceptance %s: %w", message.MessageID, err)
	}
	ack, err := decodeAgentNATSJobAcceptanceAck(response)
	if err != nil {
		return err
	}
	if ack.MessageID != message.MessageID || ack.DeviceID != message.DeviceID ||
		ack.JobID != message.JobID || ack.ClaimID != message.ClaimID ||
		ack.AcceptanceID != message.AcceptanceID || ack.AcceptedAt != message.AcceptedAt {
		return errors.New("NATS durable Job acceptance acknowledgement does not match the persisted claim receipt")
	}
	if !ack.Accepted {
		return &HTTPStatusError{
			StatusCode: ack.HTTPStatus,
			Path: "/api/v1/devices/" + c.cfg.DeviceID + "/jobs/" + pending.ID + "/accept",
			Code: ack.Error,
		}
	}
	if ack.Status != "accepted" && ack.Status != "already_recorded" {
		return errors.New("NATS durable Job acceptance acknowledgement has an unsupported status")
	}
	return nil
}

// newAgentNATSDeviceHeartbeatMessage builds a versioned device presence check-in.
func newAgentNATSDeviceHeartbeatMessage(deviceID string, data map[string]any, reportedAt time.Time) (agentNATSDeviceHeartbeatMessage, error) {
	if !agentNATSResultUUIDPattern.MatchString(deviceID) || data == nil || reportedAt.IsZero() {
		return agentNATSDeviceHeartbeatMessage{}, errors.New("Agent NATS device heartbeat identity or timestamp is invalid")
	}
	hostname, _ := data["hostname"].(string)
	osFamily, _ := data["os_family"].(string)
	osVersion, _ := data["os_version"].(string)
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return agentNATSDeviceHeartbeatMessage{}, err
	}
	message := agentNATSDeviceHeartbeatMessage{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSDeviceHeartbeatType,
		MessageID: messageID,
		DeviceID: deviceID,
		Hostname: hostname,
		OSFamily: osFamily,
		OSVersion: osVersion,
		ReportedAt: reportedAt.UTC(),
	}
	if _, err := encodeAgentNATSDeviceHeartbeat(message); err != nil {
		return agentNATSDeviceHeartbeatMessage{}, err
	}
	return message, nil
}

// encodeAgentNATSDeviceHeartbeat validates and encodes a device presence check-in.
func encodeAgentNATSDeviceHeartbeat(message agentNATSDeviceHeartbeatMessage) ([]byte, error) {
	if message.ProtocolVersion != agentNATSWorkMessageVersion ||
		message.Type != agentNATSDeviceHeartbeatType ||
		!agentNATSResultUUIDPattern.MatchString(message.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(message.DeviceID) ||
		len(message.Hostname) > agentNATSDeviceHostnameMaxBytes ||
		strings.TrimSpace(message.Hostname) != message.Hostname ||
		strings.ContainsAny(message.Hostname, "\r\n") ||
		len(message.OSFamily) == 0 || len(message.OSFamily) > agentNATSDeviceOSFamilyMaxBytes ||
		!brokerIdentityToken.MatchString(message.OSFamily) ||
		len(message.OSVersion) > agentNATSDeviceOSVersionMaxBytes ||
		strings.TrimSpace(message.OSVersion) != message.OSVersion ||
		strings.ContainsAny(message.OSVersion, "\r\n") ||
		message.ReportedAt.IsZero() {
		return nil, errors.New("Agent NATS device heartbeat has an unsupported version or invalid identity/platform fields")
	}
	payload, err := json.Marshal(message)
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS device heartbeat: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSDeviceHeartbeatMaxBytes {
		return nil, errors.New("Agent NATS device heartbeat is empty or oversized")
	}
	return payload, nil
}

// decodeAgentNATSDeviceHeartbeat decodes a strict versioned device presence check-in.
func decodeAgentNATSDeviceHeartbeat(payload []byte) (agentNATSDeviceHeartbeatMessage, error) {
	if len(payload) == 0 || len(payload) > agentNATSDeviceHeartbeatMaxBytes {
		return agentNATSDeviceHeartbeatMessage{}, errors.New("Agent NATS device heartbeat is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var message agentNATSDeviceHeartbeatMessage
	if err := decoder.Decode(&message); err != nil {
		return agentNATSDeviceHeartbeatMessage{}, errors.New("Agent NATS device heartbeat is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSDeviceHeartbeatMessage{}, errors.New("Agent NATS device heartbeat contains trailing JSON")
	}
	if _, err := encodeAgentNATSDeviceHeartbeat(message); err != nil {
		return agentNATSDeviceHeartbeatMessage{}, err
	}
	return message, nil
}

// decodeAgentNATSDeviceHeartbeatAck decodes a strict correlated check-in acknowledgement.
func decodeAgentNATSDeviceHeartbeatAck(payload []byte) (agentNATSDeviceHeartbeatAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSDeviceHeartbeatMaxBytes {
		return agentNATSDeviceHeartbeatAck{}, errors.New("Agent NATS device heartbeat acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSDeviceHeartbeatAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSDeviceHeartbeatAck{}, errors.New("Agent NATS device heartbeat acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSDeviceHeartbeatAck{}, errors.New("Agent NATS device heartbeat acknowledgement contains trailing JSON")
	}
	if ack.ProtocolVersion != agentNATSWorkMessageVersion ||
		ack.Type != agentNATSDeviceHeartbeatAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) ||
		ack.ServerTime.IsZero() {
		return agentNATSDeviceHeartbeatAck{}, errors.New("Agent NATS device heartbeat acknowledgement has invalid fields")
	}
	return ack, nil
}

// sendDeviceHeartbeatNATS publishes device presence and requires a matching Server acknowledgement.
func (c *Client) sendDeviceHeartbeatNATS(ctx context.Context, data map[string]any) error {
	if c == nil || c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return errors.New("Agent NATS device heartbeat transport is not ready")
	}
	if ctx == nil {
		return errors.New("Agent NATS device heartbeat context is required")
	}
	message, err := newAgentNATSDeviceHeartbeatMessage(c.cfg.DeviceID, data, time.Now().UTC())
	if err != nil {
		return err
	}
	payload, err := encodeAgentNATSDeviceHeartbeat(message)
	if err != nil {
		return err
	}
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(ctx, subject, payload)
	if err != nil {
		return fmt.Errorf("send NATS device heartbeat %s: %w", message.MessageID, err)
	}
	ack, err := decodeAgentNATSDeviceHeartbeatAck(response)
	if err != nil {
		return err
	}
	if ack.MessageID != message.MessageID || ack.DeviceID != message.DeviceID {
		return errors.New("NATS device heartbeat acknowledgement correlation does not match the request")
	}
	if !ack.Accepted {
		return &HTTPStatusError{
			StatusCode: ack.HTTPStatus,
			Path: "/api/v1/devices/" + c.cfg.DeviceID + "/heartbeat",
			Code: ack.Error,
		}
	}
	if ack.Status != "ok" {
		return errors.New("NATS device heartbeat acknowledgement has an unsupported status")
	}
	return nil
}

// newAgentNATSJobHeartbeatMessage builds a sequenced heartbeat for the pending job.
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

// encodeAgentNATSJobHeartbeat validates and encodes a NATS job heartbeat.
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

// decodeAgentNATSJobHeartbeatAck decodes a validated NATS heartbeat acknowledgement.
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

// sendJobHeartbeatNATS publishes a job heartbeat and waits for acknowledgement.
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

// receiveNATSJobForceCancel handles a Force Cancel message received from NATS.
func (c *Client) receiveNATSJobForceCancel(connection *nats.Conn,message *nats.Msg)error{
	if c==nil||c.journal==nil||connection==nil||message==nil{return errors.New("Agent Force cancel receiver is unavailable")}
	control,err:=decodeAgentNATSJobForceCancelMessage(message.Data);if err!=nil{return err}
	if control.DeviceID!=c.cfg.DeviceID||!agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID){return errors.New("NATS Force cancel is addressed to another device")}
	expected:="euryphos.v1.devices."+c.cfg.DeviceID+".control"
	if message.Subject!=expected{return errors.New("NATS Force cancel arrived on an unexpected control subject")}
	if _,err:=c.journal.PutJSONIfAbsent(agentNATSForceCancelKeyPrefix+control.RequestID,control);err!=nil{
		return fmt.Errorf("persist encrypted Force cancel tombstone: %w",err)
	}
	c.signalNATSWorkAvailable()
	c.cancelActiveJobForControl(control)
	return nil
}

// decodeAgentNATSWorkAvailable decodes and validates a NATS work notification.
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

// encodeAgentNATSWorkReceipt encodes the receipt for a NATS work notification.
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

// decodeAgentNATSWorkReceiptAck validates the Server's durable receipt acknowledgement.
func decodeAgentNATSWorkReceiptAck(payload []byte) (agentNATSWorkReceiptAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSWorkMessageMaxBytes {
		return agentNATSWorkReceiptAck{}, errors.New("NATS work receipt acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSWorkReceiptAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSWorkReceiptAck{}, errors.New("NATS work receipt acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSWorkReceiptAck{}, errors.New("NATS work receipt acknowledgement contains trailing JSON")
	}
	if ack.ProtocolVersion != agentNATSWorkMessageVersion ||
		ack.Type != agentNATSWorkReceiptAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		!ack.Accepted ||
		(ack.Status != "acknowledged" && ack.Status != "already_acknowledged") {
		return agentNATSWorkReceiptAck{}, errors.New("NATS work receipt acknowledgement has an unsupported version, identity, or status")
	}
	return ack, nil
}

// signalNATSWorkAvailable wakes the Agent worker after a new work notification.
func (c *Client) signalNATSWorkAvailable() {
	if c == nil || c.natsWorkWake == nil {
		return
	}
	select {
	case c.natsWorkWake <- struct{}{}:
	default:
	}
}

// receiveNATSWorkAvailable persists a work notification before acknowledging it.
func (c *Client) receiveNATSWorkAvailable(connection *nats.Conn, message *nats.Msg) error {
	if c == nil || c.journal == nil || connection == nil || message == nil {
		return errors.New("Agent NATS inbox, journal, or connection is unavailable")
	}
	if len(message.Data) == 0 || len(message.Data) > agentNATSWorkMessageMaxBytes {
		return errors.New("Agent NATS work notification is empty or oversized")
	}
	var header struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(message.Data, &header); err != nil {
		return errors.New("Agent NATS work notification header is malformed")
	}
	if header.Type == agentNATSPolicySyncWakeType {
		return c.receiveNATSPolicySyncWake(connection, message)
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
	fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: encrypted work notification persisted", work.MessageID)
	// Wake the ordinary cycle and also make an immediate bounded receipt
	// attempt. The cycle performs the durable retry on every subsequent pass,
	// including after an ACK was committed by the Server but its reply was lost.
	c.signalNATSWorkAvailable()
	if c.natsRuntime != nil && c.natsRuntime.Ready() {
		parent := context.Background()
		if c.natsRuntime.ctx != nil {
			parent = c.natsRuntime.ctx
		}
		receiptContext, cancel := context.WithTimeout(parent, 5*time.Second)
		err := c.retryPendingNATSWorkReceipts(receiptContext)
		cancel()
		if err != nil {
			return fmt.Errorf("retry encrypted NATS work receipt after notification %s: %w", work.MessageID, err)
		}
	}
	return nil
}

// retryPendingNATSWorkReceipts replays durable work receipts until the Server
// confirms the corresponding SQL outbox acknowledgement. It also handles the
// lost-reply case where the Server has already marked its outbox row
// acknowledged and therefore will not publish the work notification again.
func (c *Client) retryPendingNATSWorkReceipts(ctx context.Context) error {
	if c == nil || c.journal == nil || ctx == nil {
		return nil
	}
	c.natsWorkReceiptMu.Lock()
	defer c.natsWorkReceiptMu.Unlock()
	keys, err := c.journal.KeysWithPrefix(agentNATSInboxKeyPrefix)
	if err != nil {
		return fmt.Errorf("list encrypted NATS inbox before work receipt retry: %w", err)
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return nil
	}
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !strings.HasPrefix(key, agentNATSInboxKeyPrefix) {
			return fmt.Errorf("refuse to process encrypted inbox key outside NATS namespace: %q", key)
		}
		var header struct {
			Type string `json:"type"`
		}
		found, err := c.journal.GetJSON(key, &header)
		if err != nil {
			return fmt.Errorf("inspect encrypted NATS inbox entry %q: %w", key, err)
		}
		if !found || header.Type != agentNATSWorkAvailableType {
			continue
		}
		var work agentNATSWorkAvailableMessage
		found, err = c.journal.GetJSON(key, &work)
		if err != nil {
			return fmt.Errorf("read encrypted NATS work notification %q: %w", key, err)
		}
		if !found {
			continue
		}
		if key != agentNATSInboxKeyPrefix+work.MessageID ||
			work.ProtocolVersion != agentNATSWorkMessageVersion ||
			work.Type != agentNATSWorkAvailableType ||
			!agentNATSResultUUIDPattern.MatchString(work.MessageID) ||
			!agentNATSResultUUIDPattern.MatchString(work.JobID) ||
			work.DeviceID != c.cfg.DeviceID ||
			!agentNATSResultUUIDPattern.MatchString(work.DeviceID) ||
			work.CreatedAt.IsZero() {
			return fmt.Errorf("encrypted NATS work notification %q has invalid version or device/message identity", key)
		}
		receipt, err := encodeAgentNATSWorkReceipt(work, time.Now().UTC())
		if err != nil {
			return fmt.Errorf("encode encrypted NATS work receipt %q: %w", key, err)
		}
		receiptSubject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
		requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		response, requestErr := c.natsRuntime.Request(requestCtx, receiptSubject, receipt)
		cancel()
		if requestErr != nil {
			fmt.Fprintln(os.Stderr, "Euryphos Agent NATS work receipt retry deferred:", work.MessageID, requestErr)
			break
		}
		if response == nil {
			fmt.Fprintln(os.Stderr, "Euryphos Agent NATS work receipt retry returned an empty ACK:", work.MessageID)
			break
		}
		ack, err := decodeAgentNATSWorkReceiptAck(response)
		if err != nil || ack.MessageID != work.MessageID || ack.JobID != work.JobID || ack.DeviceID != work.DeviceID {
			fmt.Fprintln(os.Stderr, "Euryphos Agent NATS work receipt retry received an invalid or uncorrelated ACK:", work.MessageID, err)
			break
		}
		if err := c.journal.Delete(key); err != nil {
			return fmt.Errorf("retire acknowledged encrypted NATS work notification %s: %w", work.MessageID, err)
		}
	}
	return nil
}

// natsInboxSnapshot captures encrypted inbox keys before an authoritative
// Job claim/Policy sync cycle. Work notifications are retired only by their
// correlated Server receipt ACK; Policy wake entries retain the original
// cycle-based cleanup behavior.
func (c *Client) natsInboxSnapshot() ([]string, error) {
	if c == nil || c.journal == nil {
		return nil, nil
	}
	return c.journal.KeysWithPrefix(agentNATSInboxKeyPrefix)
}

// clearNATSPolicyWakeInboxSnapshot clears only Policy wake entries that were
// included in a completed authoritative sync cycle. Unacknowledged work
// notifications are deliberately retained until their NATS receipt ACK.
func (c *Client) clearNATSPolicyWakeInboxSnapshot(keys []string) error {
	if c == nil || c.journal == nil {
		return nil
	}
	for _, key := range keys {
		if !strings.HasPrefix(key, agentNATSInboxKeyPrefix) {
			return errors.New("refuse to inspect an encrypted journal key outside the NATS inbox namespace")
		}
		var envelope struct {
			Type string `json:"type"`
		}
		found, err := c.journal.GetJSON(key, &envelope)
		if err != nil {
			return fmt.Errorf("inspect encrypted NATS inbox entry %q: %w", key, err)
		}
		if !found || envelope.Type != agentNATSPolicySyncWakeType {
			continue
		}
		if err := c.journal.Delete(key); err != nil {
			return fmt.Errorf("clear processed NATS Policy wake notification: %w", err)
		}
	}
	return nil
}

// sleepAgentContextOrNATSWork waits for cancellation, a work notification, or the next poll.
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


type agentNATSJobClaimResolutionRequest struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	MessageID       string    `json:"message_id"`
	DeviceID        string    `json:"device_id"`
	JobID           string    `json:"job_id"`
	ClaimID         string    `json:"claim_id"`
	RequestedAt     time.Time `json:"requested_at"`
}

type agentNATSJobClaimResolutionAck struct {
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	MessageID       string `json:"message_id"`
	DeviceID        string `json:"device_id"`
	JobID           string `json:"job_id"`
	ClaimID         string `json:"claim_id"`
	Accepted        bool   `json:"accepted"`
	HTTPStatus      int    `json:"http_status"`
	JournalAction   string `json:"journal_action,omitempty"`
	Error           string `json:"error,omitempty"`
}

func validateAgentNATSJobClaimResolutionRequest(request agentNATSJobClaimResolutionRequest) error {
	if request.ProtocolVersion != agentNATSWorkMessageVersion ||
		request.Type != agentNATSJobClaimResolutionRequestType ||
		!agentNATSResultUUIDPattern.MatchString(request.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(request.DeviceID) ||
		!agentNATSResultUUIDPattern.MatchString(request.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(request.ClaimID) ||
		request.RequestedAt.IsZero() {
		return errors.New("Agent NATS Job claim-resolution request has an unsupported version or invalid identity")
	}
	return nil
}

func encodeAgentNATSJobClaimResolutionRequest(request agentNATSJobClaimResolutionRequest) ([]byte, error) {
	if err := validateAgentNATSJobClaimResolutionRequest(request); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS Job claim-resolution request: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSJobClaimResolutionMaxBytes {
		return nil, errors.New("Agent NATS Job claim-resolution request is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSJobClaimResolutionRequest(payload []byte) (agentNATSJobClaimResolutionRequest, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobClaimResolutionMaxBytes {
		return agentNATSJobClaimResolutionRequest{}, errors.New("Agent NATS Job claim-resolution request is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request agentNATSJobClaimResolutionRequest
	if err := decoder.Decode(&request); err != nil {
		return agentNATSJobClaimResolutionRequest{}, errors.New("Agent NATS Job claim-resolution request is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSJobClaimResolutionRequest{}, errors.New("Agent NATS Job claim-resolution request contains trailing JSON")
	}
	if err := validateAgentNATSJobClaimResolutionRequest(request); err != nil {
		return agentNATSJobClaimResolutionRequest{}, err
	}
	return request, nil
}

func validateAgentNATSJobClaimResolutionAck(ack agentNATSJobClaimResolutionAck) error {
	if ack.ProtocolVersion != agentNATSWorkMessageVersion ||
		ack.Type != agentNATSJobClaimResolutionAckType ||
		!agentNATSResultUUIDPattern.MatchString(ack.MessageID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.DeviceID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.JobID) ||
		!agentNATSResultUUIDPattern.MatchString(ack.ClaimID) ||
		ack.HTTPStatus < 100 || ack.HTTPStatus > 599 ||
		ack.Accepted != (ack.HTTPStatus >= 200 && ack.HTTPStatus < 300) {
		return errors.New("Agent NATS Job claim-resolution acknowledgement has invalid identity or status")
	}
	if ack.Accepted {
		if ack.Error != "" ||
			(ack.JournalAction != "retain" && ack.JournalAction != "retire" && ack.JournalAction != "retire_if_not_started") {
			return errors.New("Agent NATS Job claim-resolution acknowledgement has an invalid journal action")
		}
	} else if ack.JournalAction != "" || ack.Error == "" || len(ack.Error) > 128 {
		return errors.New("Agent NATS Job claim-resolution rejection has invalid fields")
	}
	return nil
}

func encodeAgentNATSJobClaimResolutionAck(ack agentNATSJobClaimResolutionAck) ([]byte, error) {
	if err := validateAgentNATSJobClaimResolutionAck(ack); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(ack)
	if err != nil {
		return nil, fmt.Errorf("encode Agent NATS Job claim-resolution acknowledgement: %w", err)
	}
	if len(payload) == 0 || len(payload) > agentNATSJobClaimResolutionMaxBytes {
		return nil, errors.New("Agent NATS Job claim-resolution acknowledgement is empty or oversized")
	}
	return payload, nil
}

func decodeAgentNATSJobClaimResolutionAck(payload []byte) (agentNATSJobClaimResolutionAck, error) {
	if len(payload) == 0 || len(payload) > agentNATSJobClaimResolutionMaxBytes {
		return agentNATSJobClaimResolutionAck{}, errors.New("Agent NATS Job claim-resolution acknowledgement is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var ack agentNATSJobClaimResolutionAck
	if err := decoder.Decode(&ack); err != nil {
		return agentNATSJobClaimResolutionAck{}, errors.New("Agent NATS Job claim-resolution acknowledgement is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return agentNATSJobClaimResolutionAck{}, errors.New("Agent NATS Job claim-resolution acknowledgement contains trailing JSON")
	}
	if err := validateAgentNATSJobClaimResolutionAck(ack); err != nil {
		return agentNATSJobClaimResolutionAck{}, err
	}
	return ack, nil
}

func validateAgentNATSJobClaimResolutionCorrelation(
	ack agentNATSJobClaimResolutionAck, request agentNATSJobClaimResolutionRequest,
) error {
	if ack.MessageID != request.MessageID || ack.DeviceID != request.DeviceID ||
		ack.JobID != request.JobID || ack.ClaimID != request.ClaimID {
		return errors.New("Agent NATS Job claim-resolution acknowledgement correlation does not match the request")
	}
	if !ack.Accepted {
		return &HTTPStatusError{
			StatusCode: ack.HTTPStatus,
			Path: "/api/v1/devices/" + request.DeviceID + "/jobs/" + request.JobID + "/claims/" + request.ClaimID,
			Code: ack.Error,
		}
	}
	return nil
}

// resolveJobClaimNATS asks the Server whether a specific prior claim journal may
// be retired. The operation is read-only and has no HTTPS fallback.
func (c *Client) resolveJobClaimNATS(
	ctx context.Context, jobID, claimID string,
) (string, error) {
	if c == nil || ctx == nil {
		return "", errors.New("Agent NATS claim-resolution client and context are required")
	}
	if !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) ||
		!agentNATSResultUUIDPattern.MatchString(jobID) ||
		!agentNATSResultUUIDPattern.MatchString(claimID) {
		return "", errors.New("Agent NATS claim resolution requires valid device, Job and claim identities")
	}
	if c.jobClaimResolutionNATSOverride != nil {
		journalAction, err := c.jobClaimResolutionNATSOverride(ctx, c, jobID, claimID)
		if err != nil {
			return "", err
		}
		if journalAction != "retain" && journalAction != "retire" && journalAction != "retire_if_not_started" {
			return "", errors.New("Agent NATS claim-resolution override returned an invalid journal action")
		}
		return journalAction, nil
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return "", errors.New("Agent NATS claim-resolution transport is not ready; local claim journal remains retained for NATS retry")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		return "", err
	}
	request := agentNATSJobClaimResolutionRequest{
		ProtocolVersion: agentNATSWorkMessageVersion,
		Type: agentNATSJobClaimResolutionRequestType,
		MessageID: messageID,
		DeviceID: c.cfg.DeviceID,
		JobID: jobID,
		ClaimID: claimID,
		RequestedAt: time.Now().UTC(),
	}
	payload, err := encodeAgentNATSJobClaimResolutionRequest(request)
	if err != nil {
		return "", err
	}
	requestCtx, cancel := context.WithTimeout(ctx, agentNATSJobClaimResolutionTimeout)
	defer cancel()
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(requestCtx, subject, payload)
	if err != nil {
		return "", fmt.Errorf("request NATS claim resolution for Job %s claim %s: %w", jobID, claimID, err)
	}
	ack, err := decodeAgentNATSJobClaimResolutionAck(response)
	if err != nil {
		return "", err
	}
	if err := validateAgentNATSJobClaimResolutionCorrelation(ack, request); err != nil {
		return "", err
	}
	return ack.JournalAction, nil
}