package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

func validateAgentNATSJobClaimResolutionRequest(r agentNATSJobClaimResolutionRequest) error {
	if r.ProtocolVersion != agentNATSWorkMessageVersion || r.Type != agentNATSJobClaimResolutionRequestType ||
		!agentNATSResultUUIDPattern.MatchString(r.MessageID) || !agentNATSResultUUIDPattern.MatchString(r.DeviceID) ||
		!agentNATSResultUUIDPattern.MatchString(r.JobID) || !agentNATSResultUUIDPattern.MatchString(r.ClaimID) ||
		r.RequestedAt.IsZero() {
		return errors.New("Agent NATS Job claim-resolution request has an unsupported version or invalid identity")
	}
	return nil
}

func encodeAgentNATSJobClaimResolutionRequest(r agentNATSJobClaimResolutionRequest) ([]byte, error) {
	if err := validateAgentNATSJobClaimResolutionRequest(r); err != nil { return nil, err }
	b, err := json.Marshal(r)
	if err != nil { return nil, fmt.Errorf("encode Agent NATS Job claim-resolution request: %w", err) }
	if len(b) == 0 || len(b) > agentNATSJobClaimResolutionMaxBytes { return nil, errors.New("Agent NATS Job claim-resolution request is empty or oversized") }
	return b, nil
}

func decodeAgentNATSJobClaimResolutionRequest(b []byte) (agentNATSJobClaimResolutionRequest, error) {
	if len(b) == 0 || len(b) > agentNATSJobClaimResolutionMaxBytes { return agentNATSJobClaimResolutionRequest{}, errors.New("Agent NATS Job claim-resolution request is empty or oversized") }
	d := json.NewDecoder(bytes.NewReader(b)); d.DisallowUnknownFields()
	var r agentNATSJobClaimResolutionRequest
	if err := d.Decode(&r); err != nil { return r, errors.New("Agent NATS Job claim-resolution request is malformed") }
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF { return r, errors.New("Agent NATS Job claim-resolution request contains trailing JSON") }
	if err := validateAgentNATSJobClaimResolutionRequest(r); err != nil { return r, err }
	return r, nil
}

func validateAgentNATSJobClaimResolutionAck(a agentNATSJobClaimResolutionAck) error {
	if a.ProtocolVersion != agentNATSWorkMessageVersion || a.Type != agentNATSJobClaimResolutionAckType ||
		!agentNATSResultUUIDPattern.MatchString(a.MessageID) || !agentNATSResultUUIDPattern.MatchString(a.DeviceID) ||
		!agentNATSResultUUIDPattern.MatchString(a.JobID) || !agentNATSResultUUIDPattern.MatchString(a.ClaimID) ||
		a.HTTPStatus < 100 || a.HTTPStatus > 599 || a.Accepted != (a.HTTPStatus >= 200 && a.HTTPStatus < 300) {
		return errors.New("Agent NATS Job claim-resolution acknowledgement has invalid identity or status")
	}
	if a.Accepted {
		if a.Error != "" || (a.JournalAction != "retain" && a.JournalAction != "retire" && a.JournalAction != "retire_if_not_started") {
			return errors.New("positive Agent NATS Job claim-resolution acknowledgement has an invalid journal action")
		}
	} else if a.JournalAction != "" || a.Error == "" || len(a.Error) > 128 {
		return errors.New("negative Agent NATS Job claim-resolution acknowledgement has invalid fields")
	}
	return nil
}

func encodeAgentNATSJobClaimResolutionAck(a agentNATSJobClaimResolutionAck) ([]byte, error) {
	if err := validateAgentNATSJobClaimResolutionAck(a); err != nil { return nil, err }
	b, err := json.Marshal(a)
	if err != nil { return nil, fmt.Errorf("encode Agent NATS Job claim-resolution acknowledgement: %w", err) }
	if len(b) == 0 || len(b) > agentNATSJobClaimResolutionMaxBytes { return nil, errors.New("Agent NATS Job claim-resolution acknowledgement is empty or oversized") }
	return b, nil
}

func decodeAgentNATSJobClaimResolutionAck(b []byte) (agentNATSJobClaimResolutionAck, error) {
	if len(b) == 0 || len(b) > agentNATSJobClaimResolutionMaxBytes { return agentNATSJobClaimResolutionAck{}, errors.New("Agent NATS Job claim-resolution acknowledgement is empty or oversized") }
	d := json.NewDecoder(bytes.NewReader(b)); d.DisallowUnknownFields()
	var a agentNATSJobClaimResolutionAck
	if err := d.Decode(&a); err != nil { return a, errors.New("Agent NATS Job claim-resolution acknowledgement is malformed") }
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF { return a, errors.New("Agent NATS Job claim-resolution acknowledgement contains trailing JSON") }
	if err := validateAgentNATSJobClaimResolutionAck(a); err != nil { return a, err }
	return a, nil
}

func validateAgentNATSJobClaimResolutionCorrelation(a agentNATSJobClaimResolutionAck, r agentNATSJobClaimResolutionRequest) error {
	if a.MessageID != r.MessageID || a.DeviceID != r.DeviceID || a.JobID != r.JobID || a.ClaimID != r.ClaimID {
		return errors.New("Agent NATS Job claim-resolution acknowledgement does not match the requested claim")
	}
	if !a.Accepted {
		return &HTTPStatusError{StatusCode:a.HTTPStatus,Path:"/api/v1/devices/"+r.DeviceID+"/jobs/"+r.JobID+"/claims/"+r.ClaimID,Code:a.Error}
	}
	return nil
}

// resolveJobClaimNATS asks the Server whether a local pending claim/tombstone
// may be retired. The query is read-only, so each retry uses a fresh message ID;
// job/device/claim identity remains strictly correlated in every response.
func (c *Client) resolveJobClaimNATS(ctx context.Context, jobID, claimID string) (string, error) {
	if c == nil || ctx == nil { return "", errors.New("Agent and context are required for NATS Job claim resolution") }
	if c.jobClaimResolutionNATSOverride != nil { return c.jobClaimResolutionNATSOverride(ctx,c,jobID,claimID) }
	if !agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) || !agentNATSResultUUIDPattern.MatchString(jobID) || !agentNATSResultUUIDPattern.MatchString(claimID) {
		return "", errors.New("NATS Job claim-resolution identity is invalid")
	}
	if c.natsRuntime == nil || !c.natsRuntime.Ready() {
		return "", errors.New("Agent NATS Job claim-resolution transport is unavailable; local claim journal remains retained for NATS retry")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil { return "", err }
	r := agentNATSJobClaimResolutionRequest{
		ProtocolVersion:agentNATSWorkMessageVersion,Type:agentNATSJobClaimResolutionRequestType,
		MessageID:messageID,DeviceID:c.cfg.DeviceID,JobID:jobID,ClaimID:claimID,RequestedAt:time.Now().UTC(),
	}
	payload, err := encodeAgentNATSJobClaimResolutionRequest(r)
	if err != nil { return "", err }
	requestCtx,cancel:=context.WithTimeout(ctx,agentNATSJobClaimResolutionTimeout);defer cancel()
	response,err:=c.natsRuntime.Request(requestCtx,"euryphos.v1.devices."+c.cfg.DeviceID+".results",payload)
	if err!=nil{return "",fmt.Errorf("request NATS Job claim resolution %s: %w",messageID,err)}
	ack,err:=decodeAgentNATSJobClaimResolutionAck(response)
	if err!=nil{return "",err}
	if err:=validateAgentNATSJobClaimResolutionCorrelation(ack,r);err!=nil{return "",err}
	return ack.JournalAction,nil
}
