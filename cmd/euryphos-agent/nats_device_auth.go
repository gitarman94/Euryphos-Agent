package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

type agentNATSAuthError struct {
	subject string
	err     error
}

// isNATSPermissionViolation reports whether a NATS error indicates an authorization denial.
func isNATSPermissionViolation(err error, subject string) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "permission") && (subject == "" || strings.Contains(err.Error(), subject))
}

// awaitNATSPermissionViolation waits for the Agent NATS client to report an authorization denial.
func awaitNATSPermissionViolation(ctx context.Context, events <-chan agentNATSAuthError, subject string) error {
	if ctx == nil {
		return errors.New("NATS authorization-check context is required")
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		select {
		case event := <-events:
			if isNATSPermissionViolation(event.err, subject) ||
				(event.subject == subject && isNATSPermissionViolation(event.err, "")) {
				return nil
			}
			// NATS may deliver an earlier asynchronous error after the caller
			// has started waiting. It is not evidence for this operation unless
			// it names the exact subject being tested.

		case <-timer.C:
			return fmt.Errorf("broker did not reject unauthorized access to %q", subject)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// verifyNATSDeviceAuthorization is an explicit diagnostic command, not the
// Agent's routine messaging loop. It proves certificate authentication and
// the current device's narrow publish/subscribe scope without moving
// heartbeat, inventory, jobs or results off the existing HTTPS path.
func (c *Client) verifyNATSDeviceAuthorization(ctx context.Context) error {
	if c == nil {
		return errors.New("Agent configuration is unavailable")
	}
	if err := c.refreshServerCertificateRevocationList(ctx); err != nil {
		return fmt.Errorf("refresh signed Server CRL before NATS authorization check: %w", err)
	}
	config, err := agentNATSDeviceConfigFromEnvironment(c.cfg, c.configPath)
	if err != nil {
		return err
	}
	authErrors := make(chan agentNATSAuthError, 16)
	connection, inboxPrefix, err := connectAgentNATS(ctx, config, "",
		nats.ErrorHandler(func(_ *nats.Conn, sub *nats.Subscription, asyncErr error) {
			subject := ""
			if sub != nil {
				subject = sub.Subject
			}
			select {
			case authErrors <- agentNATSAuthError{subject: subject, err: asyncErr}:
			default:
			}
		}),
	)
	if err != nil {
		return fmt.Errorf("authenticate to NATS using the issued endpoint certificate: %w", err)
	}
	defer connection.Close()

	devicePrefix := "euryphos.v1.devices." + c.cfg.DeviceID
	otherDeviceID := c.cfg.DeviceID[:len(c.cfg.DeviceID)-1] + "f"
	if otherDeviceID == c.cfg.DeviceID {
		otherDeviceID = c.cfg.DeviceID[:len(c.cfg.DeviceID)-1] + "e"
	}
	otherPrefix := "euryphos.v1.devices." + otherDeviceID

	// A publish and subscription on the authenticated device's own subjects
	// must be accepted before cross-device denial is tested.
	if err := connection.Publish(devicePrefix+".checkin", []byte("{}")); err != nil {
		return fmt.Errorf("publish to own check-in subject: %w", err)
	}
	if err := connection.FlushTimeout(2 * time.Second); err != nil {
		return fmt.Errorf("flush own-device check-in publish: %w", err)
	}
	ownSubscription, err := connection.Subscribe(devicePrefix+".work.>", func(*nats.Msg) {})
	if err != nil {
		return fmt.Errorf("subscribe to own work subjects: %w", err)
	}
	defer ownSubscription.Unsubscribe()
	if err := connection.FlushTimeout(2 * time.Second); err != nil {
		return fmt.Errorf("flush own-device work subscription: %w", err)
	}

	// The NATS request mux uses exactly two tokens below this connection's
	// random inbox prefix. A device may not subscribe to another session's
	// inbox even when that session belongs to the same endpoint.
	ownInboxSubject := inboxPrefix + ".auth.check"
	ownInboxSubscription, err := connection.Subscribe(ownInboxSubject, func(*nats.Msg) {})
	if err != nil {
		return fmt.Errorf("subscribe to own NATS request inbox: %w", err)
	}
	defer ownInboxSubscription.Unsubscribe()
	if err := connection.FlushTimeout(2 * time.Second); err != nil {
		return fmt.Errorf("flush own NATS request-inbox subscription: %w", err)
	}
	foreignInboxPrefix, err := newAgentNATSInboxPrefix()
	if err != nil {
		return fmt.Errorf("generate foreign NATS inbox for isolation check: %w", err)
	}
	foreignInboxSubject := foreignInboxPrefix + ".auth.check"
	foreignInboxSubscription, err := connection.Subscribe(foreignInboxSubject, func(*nats.Msg) {})
	if err != nil {
		if !isNATSPermissionViolation(err, foreignInboxSubject) {
			return fmt.Errorf("attempt to subscribe to another session's NATS inbox: %w", err)
		}
	} else {
		defer foreignInboxSubscription.Unsubscribe()
		if err := connection.FlushTimeout(2 * time.Second); err != nil && !isNATSPermissionViolation(err, foreignInboxSubject) {
			return fmt.Errorf("flush foreign NATS request-inbox subscription: %w", err)
		}
		if err := awaitNATSPermissionViolation(ctx, authErrors, foreignInboxSubject); err != nil {
			return err
		}
	}

	crossPublishSubject := otherPrefix + ".checkin"
	if err := connection.Publish(crossPublishSubject, []byte("{}")); err != nil {
		if !isNATSPermissionViolation(err, crossPublishSubject) {
			return fmt.Errorf("attempt to publish to another device: %w", err)
		}
	} else {
		if err := connection.FlushTimeout(2 * time.Second); err != nil && !isNATSPermissionViolation(err, crossPublishSubject) {
			return fmt.Errorf("flush cross-device publish: %w", err)
		}
		if err := awaitNATSPermissionViolation(ctx, authErrors, crossPublishSubject); err != nil {
			return err
		}
	}

	crossSubscribeSubject := otherPrefix + ".work.>"
	crossSubscription, err := connection.Subscribe(crossSubscribeSubject, func(*nats.Msg) {})
	if err != nil {
		if !isNATSPermissionViolation(err, crossSubscribeSubject) {
			return fmt.Errorf("attempt to subscribe to another device's work: %w", err)
		}
	} else {
		defer crossSubscription.Unsubscribe()
		if err := connection.FlushTimeout(2 * time.Second); err != nil && !isNATSPermissionViolation(err, crossSubscribeSubject) {
			return fmt.Errorf("flush cross-device subscription: %w", err)
		}
		if err := awaitNATSPermissionViolation(ctx, authErrors, crossSubscribeSubject); err != nil {
			return err
		}
	}
	return nil
}
