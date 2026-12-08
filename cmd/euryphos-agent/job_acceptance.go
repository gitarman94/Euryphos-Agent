package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// acknowledgeDurableJobAcceptance reports only after the exact claim and its
// execution payload have been persisted locally. The acceptance ID and local
// receipt time are themselves persisted before the request, so a lost reply
// is retried with the same identity and timestamp after an Agent restart.
func (c *Client) acknowledgeDurableJobAcceptance(ctx context.Context, pending *PendingJob) error {
	if c == nil || ctx == nil || pending == nil {
		return errors.New("Agent, context, and pending job are required for durable acceptance")
	}
	if pending.ID == "" || !agentNATSResultUUIDPattern.MatchString(pending.ClaimID) ||
		!agentNATSResultUUIDPattern.MatchString(c.cfg.DeviceID) {
		return errors.New("durable job acceptance identity is invalid")
	}
	if pending.Payload == nil {
		return errors.New("durable job acceptance requires the persisted execution payload")
	}
	if pending.AcceptanceID == "" && pending.AcceptedAt == "" {
		acceptanceID, err := newAgentNATSMessageID()
		if err != nil {
			return err
		}
		pending.AcceptanceID = acceptanceID
		pending.AcceptedAt = time.Now().UTC().Format(time.RFC3339Nano)
		if err := c.persistConfig(); err != nil {
			pending.AcceptanceID = ""
			pending.AcceptedAt = ""
			return fmt.Errorf("persist acceptance identity before contacting Server: %w", err)
		}
	} else if pending.AcceptanceID == "" || pending.AcceptedAt == "" {
		return errors.New("persisted durable acceptance identity is incomplete")
	}
	if !agentNATSResultUUIDPattern.MatchString(pending.AcceptanceID) {
		return errors.New("persisted durable acceptance ID is invalid")
	}
	acceptedAt, err := time.Parse(time.RFC3339Nano, pending.AcceptedAt)
	if err != nil || acceptedAt.IsZero() || acceptedAt.UTC().Format(time.RFC3339Nano) != pending.AcceptedAt {
		return errors.New("persisted durable acceptance timestamp is invalid or non-canonical")
	}

	path := "/api/v1/devices/" + c.cfg.DeviceID + "/jobs/" + pending.ID + "/accept"
	request := map[string]any{
		"claim_id": pending.ClaimID,
		"acceptance_id": pending.AcceptanceID,
		"accepted_at": pending.AcceptedAt,
	}
	var acknowledgement struct {
		Status string `json:"status"`
		AcceptanceID string `json:"acceptance_id"`
		AcceptedAt string `json:"accepted_at"`
	}
	if err := c.request(ctx, http.MethodPost, path, request, &acknowledgement, c.cfg.DeviceToken); err != nil {
		return err
	}
	if acknowledgement.AcceptanceID != pending.AcceptanceID || acknowledgement.AcceptedAt != pending.AcceptedAt {
		return errors.New("Server durable acceptance acknowledgement does not match the persisted claim receipt")
	}
	if acknowledgement.Status != "accepted" && acknowledgement.Status != "already_recorded" {
		return fmt.Errorf("Server returned unsupported durable acceptance status %q", acknowledgement.Status)
	}

	pending.Phase = "accepted"
	if err := c.persistConfig(); err != nil {
		pending.Phase = "received"
		return fmt.Errorf("persist Server-confirmed durable acceptance phase: %w", err)
	}
	return nil
}
func (c *Client) discardPendingJobAfterServerExpiry(pending *PendingJob, cause error) (bool, error) {
	var statusErr *HTTPStatusError
	if !errors.As(cause, &statusErr) || statusErr.StatusCode != http.StatusGone || statusErr.Code != "delivery_expired" {
		return false, nil
	}
	if c == nil || pending == nil || c.cfg.PendingJob == nil ||
		c.cfg.PendingJob.ID != pending.ID || c.cfg.PendingJob.ClaimID != pending.ClaimID {
		return false, errors.New("expired claim no longer matches the Agent's persisted pending job")
	}
	previous := c.cfg.PendingJob
	c.cfg.PendingJob = nil
	if err := c.persistConfig(); err != nil {
		c.cfg.PendingJob = previous
		return false, fmt.Errorf("persist removal of Server-expired unaccepted claim: %w", err)
	}
	return true, nil
}

