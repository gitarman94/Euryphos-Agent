package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	agentNATSJobClaimResolutionRequestType = "job_claim_resolution_request"
	agentNATSJobClaimResolutionAckType = "job_claim_resolution_ack"
	agentNATSJobClaimResolutionMaxBytes = 4 << 10
	agentNATSJobClaimResolutionTimeout = 5 * time.Second
)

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
	if err := validateAgentNATSJobClaimResolutionRequest(request); err != nil { return nil, err }
	payload, err := json.Marshal(request)
	if err != nil { return nil, fmt.Errorf("encode Agent NATS Job claim-resolution request: %w", err) }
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
	if err := decoder.Decode(&request); err != nil { return agentNATSJobClaimResolutionRequest{}, errors.New("Agent NATS Job claim-resolution request is malformed") }
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF { return agentNATSJobClaimResolutionRequest{}, errors.New("Agent NATS Job claim-resolution request contains trailing JSON") }
	if err := validateAgentNATSJobClaimResolutionRequest(request); err != nil { return agentNATSJobClaimResolutionRequest{}, err }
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
		if ack.Error != "" || (ack.JournalAction != "retain" && ack.JournalAction != "retire" && ack.JournalAction != "retire_if_not_started") {
			return errors.New("positive Agent NATS Job claim-resolution acknowledgement has an invalid journal action")
		}
	} else if ack.JournalAction != "" || ack.Error == "" || len(ack.Error) > 128 {
		return errors.New("negative Agent NATS Job claim-resolution acknowledgement has invalid fields")
	}
	return nil
}

func encodeAgentNATSJobClaimResolutionAck(ack agentNATSJobClaimResolutionAck) ([]byte, error) {
	if err := validateAgentNATSJobClaimResolutionAck(ack); err != nil { return nil, err }
	payload, err := json.Marshal(ack)
	if err != nil { return nil, fmt.Errorf("encode Agent NATS Job claim-resolution acknowledgement: %w", err) }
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
	if err := decoder.Decode(&ack); err != nil { return agentNATSJobClaimResolutionAck{}, errors.New("Agent NATS Job claim-resolution acknowledgement is malformed") }
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF { return agentNATSJobClaimResolutionAck{}, errors.New("Agent NATS Job claim-resolution acknowledgement contains trailing JSON") }
	if err := validateAgentNATSJobClaimResolutionAck(ack); err != nil { return agentNATSJobClaimResolutionAck{}, err }
	return ack, nil
}

func validateAgentNATSJobClaimResolutionCorrelation(ack agentNATSJobClaimResolutionAck, request agentNATSJobClaimResolutionRequest) error {
	if ack.MessageID != request.MessageID || ack.DeviceID != request.DeviceID ||
		ack.JobID != request.JobID || ack.ClaimID != request.ClaimID {
		return errors.New("Agent NATS Job claim-resolution acknowledgement does not match the requested claim")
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

// resolveJobClaimNATS asks the Server whether a local pending claim/tombstone
// may be retired. This is a read-only query; each retry gets a fresh message
// ID, while the exact job/device/claim identity remains bound in the envelope.
func (c *Client) resolveJobClaimNATS(ctx context.Context, jobID, claimID string) (string, error) {
	if c == nil || ctx == nil {
		return "", errors.New("Agent and context are required for NATS Job claim resolution")
	}
	if c.jobClaimResolutionNATSOverride != nil {
		return c.jobClaimResolutionNATSOverride(ctx, c, jobID, claimID)
	}
	if !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) ||
		!agentNATSResultUUIDPattern.MatchString(jobID) ||
		!agentNATSResultUUIDPattern.MatchString(claimID) {
		return "", errors.New("NATS Job claim-resolution identity is invalid")
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return "", errors.New("Agent NATS Job claim-resolution transport is unavailable; local claim journal remains retained for NATS retry")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil { return "", err }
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
	if err != nil { return "", err }
	requestCtx, cancel := context.WithTimeout(ctx, agentNATSJobClaimResolutionTimeout)
	defer cancel()
	subject := "euryphos.v1.devices." + c.cfg.DeviceID + ".results"
	response, err := c.natsRuntime.Request(requestCtx, subject, payload)
	if err != nil {
		return "", fmt.Errorf("request NATS Job claim resolution %s: %w", request.MessageID, err)
	}
	ack, err := decodeAgentNATSJobClaimResolutionAck(response)
	if err != nil { return "", err }
	if err := validateAgentNATSJobClaimResolutionCorrelation(ack, request); err != nil { return "", err }
	return ack.JournalAction, nil
}
