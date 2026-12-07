package main

import (
	"context"
	"testing"
	"time"
)

func TestNATSRuntimeConfigurationIsOptIn(t *testing.T) {
	for _, key := range agentNATSRuntimeEnvironmentKeys {
		t.Setenv(key, "")
	}
	if natsRuntimeConfigured() {
		t.Fatal("NATS runtime was enabled without explicit broker settings")
	}
	if runtime, err := startAgentNATSRuntime(context.Background(), &Client{}); err != nil || runtime != nil {
		t.Fatalf("unconfigured NATS runtime = (%v, %v), want (nil, nil)", runtime, err)
	}
}

func TestNATSRuntimeRejectsPartialBrokerConfiguration(t *testing.T) {
	for _, key := range agentNATSRuntimeEnvironmentKeys {
		t.Setenv(key, "")
	}
	t.Setenv("EURYPHOS_AGENT_NATS_URL", "wss://broker.example.test:443")
	if _, err := startAgentNATSRuntime(context.Background(), &Client{cfg: Config{DeviceID: "device"}}); err == nil {
		t.Fatal("partial NATS broker configuration was accepted")
	}
}

func TestNATSRuntimeRequiresContextAndClient(t *testing.T) {
	if _, err := startAgentNATSRuntime(nil, &Client{}); err == nil {
		t.Fatal("nil parent context was accepted")
	}
	if _, err := startAgentNATSRuntime(context.Background(), nil); err == nil {
		t.Fatal("nil Agent client was accepted")
	}
}

func TestAgentNATSBackoffIsBounded(t *testing.T) {
	values := []time.Duration{
		nextAgentNATSBackoff(0),
		nextAgentNATSBackoff(time.Second),
		nextAgentNATSBackoff(2 * time.Second),
		nextAgentNATSBackoff(16 * time.Second),
		nextAgentNATSBackoff(30 * time.Second),
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 30 * time.Second, 30 * time.Second}
	for i := range want {
		if values[i] != want[i] {
			t.Errorf("backoff[%d] = %s, want %s", i, values[i], want[i])
		}
	}
}

func TestWaitAgentNATSBackoffHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitAgentNATSBackoff(ctx, time.Hour) {
		t.Fatal("cancelled NATS runtime waited through its backoff")
	}
}

func TestSleepAgentContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepAgentContext(ctx, time.Hour) {
		t.Fatal("cancelled Agent service remained in its retry sleep")
	}
	if !sleepAgentContext(context.Background(), 0) {
		t.Fatal("zero-delay service wait should continue for a live context")
	}
}
