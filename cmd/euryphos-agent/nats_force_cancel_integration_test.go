package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/gitarman94/euryphos-agent/internal/agentstate"
)

// TestAgentForceCancelResultReplaysLocalTombstoneOverPinnedNATS exercises the
// reconnect path against a real pinned NATS Server. The Agent does not poll
// the Server API: it reads the encrypted local tombstone, sends its correlated
// outcome on the device results subject, and retires it only after the NATS ACK.
func TestAgentForceCancelResultReplaysLocalTombstoneOverPinnedNATS(t *testing.T) {
	binary := os.Getenv("EURYPHOS_NATS_SERVER_BIN")
	if binary == "" {
		t.Skip("EURYPHOS_NATS_SERVER_BIN is not set; CI runs this test against pinned NATS Server 2.15.3")
	}
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		t.Fatalf("pinned NATS server binary is unavailable or not executable: %v", err)
	}

	const (
		deviceID = "55555555-5555-4555-8555-555555555555"
		bootstrapToken = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
		bootstrapUser = agentBrokerBootstrapUser
	)
	serverName := "localhost"
	fixture := newAgentBrokerFixture(t, serverName, testAgentBrokerURI)
	dir := t.TempDir()
	serverCertificate := filepath.Join(dir, "broker.crt")
	serverPrivateKey := filepath.Join(dir, "broker.key")
	trustedRoots := filepath.Join(dir, "roots.pem")
	for path, data := range map[string][]byte{
		serverCertificate: fixture.chainPEM,
		serverPrivateKey: fixture.keyPEM,
		trustedRoots: fixture.rootPEM,
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	nativePort := reserveAgentNATSTestPort(t)
	websocketPort := reserveAgentNATSTestPort(t)
	nativeURL := fmt.Sprintf("nats://127.0.0.1:%d", nativePort)
	websocketURL := fmt.Sprintf("wss://127.0.0.1:%d", websocketPort)
	resultSubject := "euryphos.v1.devices." + deviceID + ".results"
	serverConfig := fmt.Sprintf(`listen: "127.0.0.1:%d"
websocket {
  listen: "127.0.0.1:%d"
  tls {
    cert_file: %q
    key_file: %q
    min_version: "1.3"
  }
}
authorization {
  users: [
    {
      user: %q
      password: %q
      permissions: {
        publish: { allow: [%q, "_INBOX.>"] }
        subscribe: { allow: [%q, "_INBOX.>"] }
      }
    }
  ]
}
`, nativePort, websocketPort, serverCertificate, serverPrivateKey, bootstrapUser, bootstrapToken, resultSubject, resultSubject)
	configPath := filepath.Join(dir, "nats-server.conf")
	if err := os.WriteFile(configPath, []byte(serverConfig), 0600); err != nil {
		t.Fatal(err)
	}

	serverContext, stopServer := context.WithCancel(context.Background())
	defer stopServer()
	command := exec.CommandContext(serverContext, binary, "-c", configPath)
	var serverOutput bytes.Buffer
	command.Stdout, command.Stderr = &serverOutput, &serverOutput
	serverDone := make(chan struct{})
	var serverErr error
	go func() {
		serverErr = command.Run()
		close(serverDone)
	}()
	t.Cleanup(func() {
		if command.Process != nil {
			_ = command.Process.Kill()
		}
		<-serverDone
	})
	waitAgentNATSTestListener(t, fmt.Sprintf("127.0.0.1:%d", nativePort), serverDone, &serverErr, &serverOutput)
	waitAgentNATSTestListener(t, fmt.Sprintf("127.0.0.1:%d", websocketPort), serverDone, &serverErr, &serverOutput)

	master, err := nats.Connect(nativeURL,
		nats.UserInfo(bootstrapUser, bootstrapToken),
		nats.Timeout(3*time.Second),
		nats.NoReconnect(),
	)
	if err != nil {
		t.Fatalf("connect test Master responder to pinned broker: %v\n%s", err, serverOutput.String())
	}
	defer master.Close()

	control := agentNATSJobForceCancelMessage{
		ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSJobForceCancelType,
		MessageID: "11111111-1111-4111-8111-111111111111",
		RequestID: "22222222-2222-4222-8222-222222222222",
		JobID: "33333333-3333-4333-8333-333333333333",
		DeviceID: deviceID, Reason: "Prevent an unclaimed instruction from starting",
		RequestedAt: time.Now().UTC(),
	}
	if err := validateAgentNATSJobForceCancelMessage(control); err != nil {
		t.Fatal(err)
	}
	received := make(chan agentNATSJobForceCancelResultMessage, 1)
	subscription, err := master.Subscribe(resultSubject, func(message *nats.Msg) {
		var result agentNATSJobForceCancelResultMessage
		if decodeErr := json.Unmarshal(message.Data, &result); decodeErr != nil {
			select { case received <- agentNATSJobForceCancelResultMessage{}: default: }
			return
		}
		ack, encodeErr := json.Marshal(agentNATSJobForceCancelAck{
			ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSJobForceCancelAckType,
			MessageID: result.MessageID, RequestID: result.RequestID, JobID: result.JobID,
			ClaimID: result.ClaimID, DeviceID: result.DeviceID, Accepted: true,
			HTTPStatus: 200, Status: "completed",
		})
		if encodeErr == nil {
			_ = message.Respond(ack)
		}
		received <- result
	})
	if err != nil {
		t.Fatal(err)
	}
	defer subscription.Unsubscribe()
	if err := master.Flush(); err != nil {
		t.Fatal(err)
	}

	agentConfig := AgentNATSConfig{
		URL: websocketURL, ServerName: serverName, CAFile: trustedRoots,
		DeploymentID: testAgentDeployment, BrokerIdentities: []string{testAgentBrokerURI},
	}
	connectContext, cancelConnect := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancelConnect()
	agentConnection, _, err := connectAgentNATS(connectContext, agentConfig, bootstrapToken, nats.NoReconnect())
	if err != nil {
		t.Fatalf("connect Agent to pinned NATS WSS: %v\n%s", err, serverOutput.String())
	}
	defer agentConnection.Close()

	journal, err := agentstate.Open(filepath.Join(dir, "force-cancel-journal.db"), bytes.Repeat([]byte{0x4c}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if _, err := journal.PutJSONIfAbsent(agentNATSForceCancelKeyPrefix+control.RequestID, control); err != nil {
		t.Fatal(err)
	}
	client := &Client{cfg: Config{DeviceID: deviceID}, journal: journal}
	client.natsRuntime = &agentNATSRuntime{client: client, connected: true, conn: agentConnection}

	reconcileContext, cancelReconcile := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelReconcile()
	if err := client.reconcileForceCancellations(reconcileContext); err != nil {
		t.Fatalf("reconcile local Force Cancel tombstone over NATS: %v", err)
	}
	select {
	case result := <-received:
		if result.MessageID != control.MessageID || result.RequestID != control.RequestID ||
			result.JobID != control.JobID || result.DeviceID != deviceID || result.Outcome != "stopped" {
			t.Fatalf("NATS Force Cancel result does not match the journaled request: %+v", result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Master did not receive the NATS Force Cancel result")
	}
	var recovered agentNATSJobForceCancelMessage
	found, err := journal.GetJSON(agentNATSForceCancelKeyPrefix+control.RequestID, &recovered)
	if err != nil || found {
		t.Fatalf("NATS-acknowledged Force Cancel tombstone was not retired: found=%t err=%v", found, err)
	}
}
