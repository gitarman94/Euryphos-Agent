package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func setAgentNATSBootstrapEnvironment(t *testing.T, caFile string) {
	t.Helper()
	t.Setenv("EURYPHOS_AGENT_NATS_URL", testAgentBrokerURL)
	t.Setenv("EURYPHOS_AGENT_NATS_SERVER_NAME", testAgentBrokerName)
	t.Setenv("EURYPHOS_AGENT_NATS_CA_FILE", caFile)
	t.Setenv("EURYPHOS_AGENT_NATS_DEPLOYMENT_ID", testAgentDeployment)
	t.Setenv("EURYPHOS_AGENT_NATS_BROKER_IDENTITIES", testAgentBrokerURI)
}

func TestAgentNATSBootstrapConfigFromEnvironment(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	caFile := writeBrokerCAFile(t, fixture.rootPEM)
	setAgentNATSBootstrapEnvironment(t, caFile)

	config, err := agentNATSBootstrapConfigFromEnvironment()
	if err != nil {
		t.Fatalf("load valid explicit NATS bootstrap settings: %v", err)
	}
	if config.URL != testAgentBrokerURL || config.ServerName != testAgentBrokerName ||
		config.CAFile != caFile || config.DeploymentID != testAgentDeployment ||
		len(config.BrokerIdentities) != 1 || config.BrokerIdentities[0] != testAgentBrokerURI ||
		config.UseDeviceCertificate {
		t.Fatalf("unexpected NATS bootstrap configuration: %+v", config)
	}
}

func TestAgentNATSBootstrapConfigRejectsMissingOrUntrustedSettings(t *testing.T) {
	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	caFile := writeBrokerCAFile(t, fixture.rootPEM)
	setAgentNATSBootstrapEnvironment(t, caFile)

	t.Run("missing CA", func(t *testing.T) {
		t.Setenv("EURYPHOS_AGENT_NATS_CA_FILE", "")
		if _, err := agentNATSBootstrapConfigFromEnvironment(); err == nil {
			t.Fatal("missing dedicated broker CA was accepted")
		}
	})
	t.Run("non-WSS endpoint", func(t *testing.T) {
		setAgentNATSBootstrapEnvironment(t, caFile)
		t.Setenv("EURYPHOS_AGENT_NATS_URL", "nats://broker.example.test:4222")
		if _, err := agentNATSBootstrapConfigFromEnvironment(); err == nil {
			t.Fatal("non-WSS NATS endpoint was accepted")
		}
	})
	t.Run("wrong deployment identity", func(t *testing.T) {
		setAgentNATSBootstrapEnvironment(t, caFile)
		t.Setenv("EURYPHOS_AGENT_NATS_BROKER_IDENTITIES", "spiffe://euryphos/other-deployment/broker-01/nats")
		if _, err := agentNATSBootstrapConfigFromEnvironment(); err == nil {
			t.Fatal("broker identity from another deployment was accepted")
		}
	})
	t.Run("empty allowlist entry", func(t *testing.T) {
		setAgentNATSBootstrapEnvironment(t, caFile)
		t.Setenv("EURYPHOS_AGENT_NATS_BROKER_IDENTITIES", testAgentBrokerURI+",")
		if _, err := agentNATSBootstrapConfigFromEnvironment(); err == nil {
			t.Fatal("empty broker identity allowlist entry was accepted")
		}
	})
}

func TestDecodeNATSBootstrapEnrollmentResponse(t *testing.T) {
	valid := []byte(`{"protocol_version":1,"status":"approved","device_id":"3d2f1e5a-4b6c-4d8e-9f10-112233445566","device_token":"` + strings.Repeat("a", 64) + `"}`)
	result, err := decodeNATSBootstrapEnrollmentResponse(valid)
	if err != nil {
		t.Fatalf("decode valid NATS enrollment response: %v", err)
	}
	if result.Status != "approved" || result.DeviceID != "3d2f1e5a-4b6c-4d8e-9f10-112233445566" ||
		result.DeviceToken != strings.Repeat("a", 64) {
		t.Fatalf("unexpected decoded NATS enrollment response: %+v", result)
	}
}

func TestDecodeNATSBootstrapEnrollmentResponseRejectsInvalidResponses(t *testing.T) {
	validID := "3d2f1e5a-4b6c-4d8e-9f10-112233445566"
	token := strings.Repeat("a", 64)
	cases := []struct {
		name string
		raw  string
	}{
		{name: "wrong protocol", raw: `{"protocol_version":2,"status":"approved","device_id":"` + validID + `","device_token":"` + token + `"}`},
		{name: "server denial", raw: `{"protocol_version":1,"error":"enrollment_rate_limited"}`},
		{name: "invalid denial code", raw: `{"protocol_version":1,"error":"denied\u000a"}`},
		{name: "invalid device ID", raw: `{"protocol_version":1,"status":"approved","device_id":"not-a-uuid","device_token":"` + token + `"}`},
		{name: "empty device token", raw: `{"protocol_version":1,"status":"approved","device_id":"` + validID + `","device_token":""}`},
		{name: "non-hex device token", raw: `{"protocol_version":1,"status":"approved","device_id":"` + validID + `","device_token":"` + strings.Repeat("g", 64) + `"}`},
		{name: "unknown field", raw: `{"protocol_version":1,"status":"approved","device_id":"` + validID + `","device_token":"` + token + `","unexpected":true}`},
		{name: "trailing JSON", raw: `{"protocol_version":1,"status":"approved","device_id":"` + validID + `","device_token":"` + token + `"}{}`},
		{name: "not approved", raw: `{"protocol_version":1,"status":"pending","device_id":"` + validID + `","device_token":"` + token + `"}`},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decodeNATSBootstrapEnrollmentResponse([]byte(test.raw)); err == nil {
				t.Fatalf("invalid NATS enrollment response was accepted: %s", test.raw)
			}
		})
	}
	if _, err := decodeNATSBootstrapEnrollmentResponse(nil); err == nil {
		t.Fatal("empty NATS enrollment response was accepted")
	}
	oversized, err := json.Marshal(map[string]any{"padding": strings.Repeat("x", maxAgentNATSBootstrapPayload+1)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeNATSBootstrapEnrollmentResponse(oversized); err == nil {
		t.Fatal("oversized NATS enrollment response was accepted")
	}
}

func TestAgentEnrollmentRejectsHTTPSOnlyTransport(t *testing.T) {
	client := &Client{
		cfg: Config{bootstrapToken: strings.Repeat("b", 64)},
		http: newHTTPClient(),
	}
	err := client.enroll(filepath.Join(t.TempDir(), "agent.json"))
	if err == nil || !strings.Contains(err.Error(), "NATS WSS bootstrap enrollment is required") {
		t.Fatalf("HTTPS-only enrollment was not rejected: %v", err)
	}
}
