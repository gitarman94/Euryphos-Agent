package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEndpointDeviceCertificateRotationCutsOverAfterProofAndNATSReconnect(t *testing.T) {
	fixture := newEndpointRenewalTestFixture(t, false)
	fixture.client.deviceCertificateRotationNATSCheck = func(context.Context) error { return nil }
	oldKey, err := os.ReadFile(fixture.client.cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	oldChain, err := os.ReadFile(fixture.client.cfg.DeviceCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err != nil {
		t.Fatalf("stage endpoint certificate renewal: %v", err)
	}
	_, _, stagedChainPath, _, err := endpointDeviceCertificateRenewalPaths(fixture.client.configPath)
	if err != nil {
		t.Fatal(err)
	}
	stagedChain, err := os.ReadFile(stagedChainPath)
	if err != nil {
		t.Fatal(err)
	}
	candidateLeaf, err := parseEndpointDeviceCertificateLeaf(stagedChain)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.client.reconcileEndpointDeviceCertificateRotation(context.Background()); err != nil {
		t.Fatalf("reconcile endpoint certificate rotation: %v", err)
	}

	activeKey, err := os.ReadFile(fixture.client.cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	activeChain, err := os.ReadFile(fixture.client.cfg.DeviceCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(activeKey, oldKey) || bytes.Equal(activeChain, oldChain) {
		t.Fatal("successful rotation did not replace both active identity files")
	}
	if err := validateEndpointDeviceCertificate(fixture.deviceID, activeKey, activeChain, time.Now()); err != nil {
		t.Fatalf("installed endpoint identity is invalid: %v", err)
	}
	// The original enrollment CSR is historical after rotation. Startup and
	// certificate checks must validate the new installed certificate/key pair,
	// not reject the legitimate rotated key because the CSR was not rewritten.
	if err := ensureEndpointDeviceIdentity(fixture.client.configPath, &fixture.client.cfg); err != nil {
		t.Fatalf("revalidate Agent identity after certificate rotation: %v", err)
	}
	if err := fixture.client.ensureEndpointDeviceCertificate(context.Background()); err != nil {
		t.Fatalf("revalidate installed certificate after rotation: %v", err)
	}
	activeLeaf, err := parseEndpointDeviceCertificateLeaf(activeChain)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(endpointCertificateFingerprint(activeLeaf), endpointCertificateFingerprint(candidateLeaf)) {
		t.Fatal("installed endpoint certificate does not match the staged replacement")
	}
	if fixture.activationCalls != 1 || fixture.finalizeCalls != 1 || fixture.rollbackCalls != 0 {
		t.Fatalf("rotation endpoint calls activation=%d finalize=%d rollback=%d",
			fixture.activationCalls, fixture.finalizeCalls, fixture.rollbackCalls)
	}
	if fixture.client.cfg.AgentAPIURL != "" || fixture.client.agentHTTP != nil {
		t.Fatal("certificate rotation unexpectedly configured an Agent HTTPS endpoint or client")
	}
	for _, path := range func() []string {
		key, csr, chain, metadata, err := endpointDeviceCertificateRenewalPaths(fixture.client.configPath)
		if err != nil { t.Fatal(err) }
		oldKeyPath, oldCertPath, err := endpointDeviceCertificateRotationBackupPaths(fixture.client.configPath)
		if err != nil { t.Fatal(err) }
		return []string{key, csr, chain, metadata, oldKeyPath, oldCertPath}
	}() {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("completed rotation left temporary identity file %s: %v", filepath.Base(path), err)
		}
	}
}

func TestAgentCycleReconcilesCertificateRotationWithoutAgentAPIURL(t *testing.T) {
	fixture := newEndpointRenewalTestFixture(t, false)
	fixture.client.deviceCertificateRotationNATSCheck = func(context.Context) error { return nil }
	fixture.client.deviceHeartbeatNATSOverride = func(context.Context, map[string]any) error { return nil }
	fixture.client.jobClaimNATSOverride = func(context.Context, *Client) (*PendingJob, error) { return nil, nil }
	fixture.client.nextInventoryAt = time.Now().Add(time.Hour)

	if fixture.client.cfg.AgentAPIURL != "" {
		t.Fatal("test fixture unexpectedly configured the legacy Agent HTTPS API URL")
	}
	if err := fixture.client.cycle(context.Background()); err != nil {
		t.Fatalf("Agent cycle should complete NATS certificate renewal and normal NATS work without AgentAPIURL: %v", err)
	}
	if fixture.stageRequests != 1 || fixture.activationCalls != 1 || fixture.finalizeCalls != 1 || fixture.rollbackCalls != 0 {
		t.Fatalf("cycle did not complete the NATS certificate lifecycle: stages=%d activation=%d finalize=%d rollback=%d",
			fixture.stageRequests, fixture.activationCalls, fixture.finalizeCalls, fixture.rollbackCalls)
	}
	if fixture.client.agentHTTP != nil {
		t.Fatal("NATS certificate lifecycle initialized a legacy Agent HTTPS client")
	}
}

func TestEndpointDeviceCertificateRotationRollsBackWhenReplacementNATSFails(t *testing.T) {
	fixture := newEndpointRenewalTestFixture(t, false)
	oldKey, err := os.ReadFile(fixture.client.cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	oldChain, err := os.ReadFile(fixture.client.cfg.DeviceCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err != nil {
		t.Fatalf("stage endpoint certificate renewal: %v", err)
	}
	checks := 0
	fixture.client.deviceCertificateRotationNATSCheck = func(context.Context) error {
		checks++
		if checks == 1 {
			return errors.New("test replacement NATS authentication failure")
		}
		return nil
	}
	err = fixture.client.reconcileEndpointDeviceCertificateRotation(context.Background())
	if err == nil || !strings.Contains(err.Error(), "previous identity restored") {
		t.Fatalf("NATS failure did not trigger a reported rollback: %v", err)
	}
	restoredKey, err := os.ReadFile(fixture.client.cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	restoredChain, err := os.ReadFile(fixture.client.cfg.DeviceCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restoredKey, oldKey) || !bytes.Equal(restoredChain, oldChain) {
		t.Fatal("NATS failure did not restore the exact previous endpoint key and certificate")
	}
	if fixture.activationCalls != 1 || fixture.rollbackCalls != 1 || fixture.finalizeCalls != 0 {
		t.Fatalf("rollback endpoint calls activation=%d rollback=%d finalize=%d",
			fixture.activationCalls, fixture.rollbackCalls, fixture.finalizeCalls)
	}
	if checks != 2 {
		t.Fatalf("expected replacement and prior-identity NATS checks, got %d", checks)
	}
	_, _, _, metadataPath, err := endpointDeviceCertificateRenewalPaths(fixture.client.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(metadataPath); !os.IsNotExist(err) {
		t.Fatalf("successful rollback left the rotation journal: %v", err)
	}
}

func TestEndpointDeviceCertificateRotationDoesNotFinalizeWithoutNATSRuntime(t *testing.T) {
	fixture := newEndpointRenewalTestFixture(t, false)
	oldKey, err := os.ReadFile(fixture.client.cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	oldChain, err := os.ReadFile(fixture.client.cfg.DeviceCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.client.stageEndpointDeviceCertificateRenewal(context.Background()); err != nil {
		t.Fatalf("stage endpoint certificate renewal: %v", err)
	}
	if fixture.client.natsRuntime != nil || fixture.client.deviceCertificateRotationNATSCheck != nil {
		t.Fatal("test must exercise the missing-NATS-runtime production path")
	}
	err = fixture.client.reconcileEndpointDeviceCertificateRotation(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rollback failed: previous identity is not connected for NATS certificate rollback") {
		t.Fatalf("missing NATS runtime did not prevent finalization and report rollback: %v", err)
	}
	restoredKey, err := os.ReadFile(fixture.client.cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	restoredChain, err := os.ReadFile(fixture.client.cfg.DeviceCertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restoredKey, oldKey) || !bytes.Equal(restoredChain, oldChain) {
		t.Fatal("missing NATS runtime did not restore the previous endpoint identity")
	}
	if fixture.activationCalls != 1 || fixture.rollbackCalls != 0 || fixture.finalizeCalls != 0 {
		t.Fatalf("expected activation only while previous NATS identity is unavailable, got activation=%d rollback=%d finalize=%d",
			fixture.activationCalls, fixture.rollbackCalls, fixture.finalizeCalls)
	}
	_, _, _, metadataPath, err := endpointDeviceCertificateRenewalPaths(fixture.client.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(metadataPath); err != nil {
		t.Fatalf("rotation journal must remain for a later NATS rollback retry: %v", err)
	}
}
