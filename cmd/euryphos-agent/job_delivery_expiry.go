package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/signing"
)

// verifyNewDeliveryExpiry accepts signed claim material only from the
// independently authenticated device-mTLS channel and a valid encrypted trust
// snapshot. The public key copied into PendingJob is the exact local trust
// entry that verified this claim; it is persisted with the signed bytes so a
// confirmed acceptance can be re-verified after rotation/revocation or restart.
func (c *Client) verifyNewDeliveryExpiry(manifestBytes, signatureBytes []byte,
	jobID, claimID string, now time.Time) (signing.TrustedInstructionKey, error) {
	if c == nil || c.journal == nil {
		return signing.TrustedInstructionKey{}, errors.New("encrypted Agent state journal is required for signed delivery expiry")
	}
	if c.cfg.AgentAPIURL == "" || c.cfg.ServerCAFile == "" {
		return signing.TrustedInstructionKey{}, errors.New("signed delivery expiry requires the independently trusted Server CA and device mTLS transport")
	}
	if len(manifestBytes) == 0 || len(manifestBytes) > signing.MaxManifestBytes ||
		len(signatureBytes) == 0 || len(signatureBytes) > signing.MaxSignatureEnvelopeSize {
		return signing.TrustedInstructionKey{}, errors.New("signed delivery expiry manifest or signature envelope is empty or oversized")
	}
	var snapshot instructionSigningTrustSnapshot
	found, err := c.journal.GetJSON(instructionSignerTrustJournalKey, &snapshot)
	if err != nil {
		return signing.TrustedInstructionKey{}, fmt.Errorf("read encrypted signer trust before claim acceptance: %w", err)
	}
	if !found {
		return signing.TrustedInstructionKey{}, errors.New("no independently authenticated instruction signer trust snapshot is installed")
	}
	if err := validateInstructionSigningTrustSnapshot(snapshot, c.cfg.DeviceID); err != nil {
		return signing.TrustedInstructionKey{}, fmt.Errorf("reject invalid encrypted signer trust snapshot: %w", err)
	}
	trustedKeys := make([]signing.TrustedInstructionKey, 0, len(snapshot.Keys))
	for _, key := range snapshot.Keys {
		publicKey, err := base64.StdEncoding.Strict().DecodeString(key.PublicKeyBase64)
		if err != nil || base64.StdEncoding.EncodeToString(publicKey) != key.PublicKeyBase64 {
			return signing.TrustedInstructionKey{}, fmt.Errorf("decode locally trusted instruction signer %q: invalid canonical base64", key.KeyID)
		}
		trustedKeys = append(trustedKeys, signing.TrustedInstructionKey{
			KeyID: key.KeyID, Algorithm: key.Algorithm,
			PublicKey: publicKey, FingerprintSHA256: key.FingerprintSHA256,
			Status: key.Status,
		})
	}
	manifest, signer, err := signing.VerifyInstructionExpirySignature(
		manifestBytes, signatureBytes, trustedKeys, c.cfg.DeviceID, jobID, claimID)
	if err != nil {
		return signing.TrustedInstructionKey{}, fmt.Errorf("verify claim-bound instruction expiry signature: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, manifest.ExpiresAt)
	if err != nil || !now.UTC().Before(expiresAt) {
		return signing.TrustedInstructionKey{}, errors.New("instruction delivery has expired")
	}
	return signer, nil
}

// verifyPendingDeliveryExpiry re-verifies the exact bytes and cached public
// key pinned when the claim was first received. checkDeadline is true only
// before creating the first acceptance record. If an acceptance ID already
// exists, the Agent may be retrying after a lost response; the Server must
// decide whether that original request was recorded before expiry. A Server
// confirmed accepted claim remains valid after its delivery deadline.
func (c *Client) verifyPendingDeliveryExpiry(pending *PendingJob, checkDeadline bool) error {
	return c.verifyPendingDeliveryExpiryAt(pending, checkDeadline, time.Now().UTC())
}

// verifyPendingDeliveryExpiryAt makes the delivery deadline an explicit input
// so exact expiry-boundary and restart/retry behavior can be tested without
// sleeps or wall-clock races. Production callers use verifyPendingDeliveryExpiry.
func (c *Client) verifyPendingDeliveryExpiryAt(pending *PendingJob, checkDeadline bool, now time.Time) error {
	if c == nil || pending == nil || len(pending.DeliveryExpiryManifest) == 0 ||
		len(pending.DeliveryExpirySignature) == 0 {
		return errors.New("pending job has no complete signed delivery expiry")
	}
	if pending.DeliverySignerKeyID == "" || len(pending.DeliverySignerPublicKey) == 0 ||
		pending.DeliverySignerFingerprint == "" || pending.DeliverySignerStatus == "" {
		return errors.New("pending signed delivery has no persisted signer trust material")
	}
	trusted := []signing.TrustedInstructionKey{{
		KeyID: pending.DeliverySignerKeyID,
		Algorithm: signing.Algorithm,
		PublicKey: append([]byte(nil), pending.DeliverySignerPublicKey...),
		FingerprintSHA256: pending.DeliverySignerFingerprint,
		Status: pending.DeliverySignerStatus,
	}}
	manifest, _, err := signing.VerifyInstructionExpirySignature(
		pending.DeliveryExpiryManifest, pending.DeliveryExpirySignature,
		trusted, c.cfg.DeviceID, pending.ID, pending.ClaimID)
	if err != nil {
		return fmt.Errorf("re-verify persisted signed delivery: %w", err)
	}
	if checkDeadline {
		expiresAt, err := time.Parse(time.RFC3339Nano, manifest.ExpiresAt)
		if err != nil || !now.UTC().Before(expiresAt) {
			return errors.New("instruction delivery expired before durable acceptance")
		}
	}
	return nil
}
