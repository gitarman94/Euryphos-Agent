package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAwaitNATSPermissionViolationRequiresExpectedSubject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	first := make(chan agentNATSAuthError, 2)
	first <- agentNATSAuthError{subject: "wrong.subject", err: errors.New("Permissions Violation for Publish")}
	first <- agentNATSAuthError{subject: "target.subject", err: errors.New("Permissions Violation for Publish to target.subject")}
	if err := awaitNATSPermissionViolation(ctx, first, "target.subject"); err != nil {
		t.Fatalf("expected scoped permission denial was not recognized: %v", err)
	}
}

func TestAwaitNATSPermissionViolationRejectsUnexpectedSubject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	events := make(chan agentNATSAuthError, 1)
	events <- agentNATSAuthError{subject: "other.subject", err: errors.New("Permissions Violation for Subscribe")}
	if err := awaitNATSPermissionViolation(ctx, events, "target.subject"); err == nil {
		t.Fatal("permission denial for an unexpected subject was accepted as proof")
	}
}

func TestAwaitNATSPermissionViolationTimesOutWhenBrokerAllowsOperation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	events := make(chan agentNATSAuthError)
	if err := awaitNATSPermissionViolation(ctx, events, "target.subject"); err == nil {
		t.Fatal("missing permission denial was accepted")
	}
}
