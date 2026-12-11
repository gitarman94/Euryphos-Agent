package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/gitarman94/euryphos-agent/internal/agentstate"
)

// TestAgentForceCancelResultReplaysLocalTombstoneOverPinnedNATS exercises
// Agent recovery and request/reply behavior against a real pinned NATS Server:
// Force Cancel tombstone replay, work-receipt replay after a lost ACK, and
// old-claim resolution retry after a lost response. No Agent HTTPS path is used.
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
	workReceipts := make(chan agentNATSWorkReceipt, 2)
	claimResolutions := make(chan agentNATSJobClaimResolutionRequest, 2)
	var workReceiptCalls atomic.Int32
	var claimResolutionCalls atomic.Int32
	subscription, err := master.Subscribe(resultSubject, func(message *nats.Msg) {
		var header struct {
			Type string `json:"type"`
		}
		if decodeErr := json.Unmarshal(message.Data, &header); decodeErr != nil {
			return
		}
		if header.Type == agentNATSJobClaimResolutionRequestType {
			request, decodeErr := decodeAgentNATSJobClaimResolutionRequest(message.Data)
			if decodeErr != nil {
				return
			}
			claimResolutionCalls.Add(1)
			claimResolutions <- request
			// Model an ambiguous request/reply failure: the first request is
			// received but its reply is lost. The Agent retries the read-only
			// resolution with a fresh request ID and the exact same claim identity.
			if claimResolutionCalls.Load() == 1 {
				return
			}
			ack, encodeErr := encodeAgentNATSJobClaimResolutionAck(agentNATSJobClaimResolutionAck{
				ProtocolVersion: agentNATSWorkMessageVersion,
				Type: agentNATSJobClaimResolutionAckType,
				MessageID: request.MessageID,
				DeviceID: request.DeviceID,
				JobID: request.JobID,
				ClaimID: request.ClaimID,
				Accepted: true,
				HTTPStatus: 200,
				JournalAction: "retire",
			})
			if encodeErr == nil {
				_ = message.Respond(ack)
			}
			return
		}
		if header.Type == agentNATSWorkReceiptType {
			var receipt agentNATSWorkReceipt
			if decodeErr := json.Unmarshal(message.Data, &receipt); decodeErr != nil {
				return
			}
			workReceiptCalls.Add(1)
			workReceipts <- receipt
			// Model the ambiguous commit/reply window: the Master commits the
			// receipt but its first reply is lost. The Agent must retry the same
			// encrypted inbox entry and accept an idempotent positive ACK.
			if workReceiptCalls.Load() == 1 {
				return
			}
			ack, encodeErr := json.Marshal(agentNATSWorkReceiptAck{
				ProtocolVersion: agentNATSWorkMessageVersion,
				Type: agentNATSWorkReceiptAckType,
				MessageID: receipt.MessageID, JobID: receipt.JobID,
				DeviceID: receipt.DeviceID, Accepted: true, Status: "already_acknowledged",
			})
			if encodeErr == nil {
				_ = message.Respond(ack)
			}
			return
		}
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

	const (
		resolutionJobID = "88888888-8888-4888-8888-888888888888"
		resolutionClaimID = "99999999-9999-4999-8999-999999999999"
	)
	firstResolutionContext, cancelFirstResolution := context.WithTimeout(context.Background(), 150*time.Millisecond)
	_, firstResolutionErr := client.resolveJobClaimNATS(firstResolutionContext, resolutionJobID, resolutionClaimID)
	cancelFirstResolution()
	if firstResolutionErr == nil {
		t.Fatal("claim resolution unexpectedly succeeded after the Master deliberately lost its first reply")
	}
	var firstResolutionMessageID string
	select {
	case request := <-claimResolutions:
		if request.DeviceID != deviceID || request.JobID != resolutionJobID || request.ClaimID != resolutionClaimID ||
			request.MessageID == "" {
			t.Fatalf("first NATS claim-resolution request has incorrect identity: %+v", request)
		}
		firstResolutionMessageID = request.MessageID
	case <-time.After(time.Second):
		t.Fatal("Master did not receive first NATS claim-resolution request")
	}
	secondResolutionContext, cancelSecondResolution := context.WithTimeout(context.Background(), 2*time.Second)
	journalAction, resolutionErr := client.resolveJobClaimNATS(secondResolutionContext, resolutionJobID, resolutionClaimID)
	cancelSecondResolution()
	if resolutionErr != nil || journalAction != "retire" {
		t.Fatalf("claim-resolution retry returned action=%q err=%v; want Server-authorized retire", journalAction, resolutionErr)
	}
	select {
	case request := <-claimResolutions:
		if request.DeviceID != deviceID || request.JobID != resolutionJobID || request.ClaimID != resolutionClaimID ||
			request.MessageID == "" || request.MessageID == firstResolutionMessageID {
			t.Fatalf("retried NATS claim-resolution request did not preserve identity with a fresh message ID: %+v first=%q", request, firstResolutionMessageID)
		}
	case <-time.After(time.Second):
		t.Fatal("Master did not receive retried NATS claim-resolution request")
	}
	if got := claimResolutionCalls.Load(); got != 2 {
		t.Fatalf("NATS claim-resolution calls=%d; want two attempts after the lost reply", got)
	}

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

	// A lost reply after a committed work receipt must not strand the
	// encrypted work inbox. The Agent retries it on a later NATS cycle and
	// retires the entry only after the idempotent Server ACK arrives.
	work := agentNATSWorkAvailableMessage{
		ProtocolVersion: agentNATSWorkMessageVersion, Type: agentNATSWorkAvailableType,
		MessageID: "66666666-6666-4666-8666-666666666666",
		JobID: "77777777-7777-4777-8777-777777777777",
		DeviceID: deviceID, CreatedAt: time.Now().UTC(),
	}
	workKey := agentNATSInboxKeyPrefix + work.MessageID
	if _, err := journal.PutJSONIfAbsent(workKey, work); err != nil {
		t.Fatal(err)
	}
	firstReceiptContext, cancelFirstReceipt := context.WithTimeout(context.Background(), 7*time.Second)
	if err := client.retryPendingNATSWorkReceipts(firstReceiptContext); err != nil {
		cancelFirstReceipt()
		t.Fatalf("retry work receipt after intentionally lost ACK: %v", err)
	}
	cancelFirstReceipt()
	select {
	case receipt := <-workReceipts:
		if receipt.MessageID != work.MessageID || receipt.JobID != work.JobID || receipt.DeviceID != work.DeviceID {
			t.Fatalf("first work receipt identity mismatch: %+v", receipt)
		}
	case <-time.After(time.Second):
		t.Fatal("Master did not receive the first work receipt attempt")
	}
	var retainedWork agentNATSWorkAvailableMessage
	found, err = journal.GetJSON(workKey, &retainedWork)
	if err != nil || !found || retainedWork != work {
		t.Fatalf("Agent did not retain work inbox after lost ACK: found=%t value=%+v err=%v", found, retainedWork, err)
	}

	secondReceiptContext, cancelSecondReceipt := context.WithTimeout(context.Background(), 2*time.Second)
	if err := client.retryPendingNATSWorkReceipts(secondReceiptContext); err != nil {
		cancelSecondReceipt()
		t.Fatalf("retry committed work receipt and accept duplicate ACK: %v", err)
	}
	cancelSecondReceipt()
	select {
	case receipt := <-workReceipts:
		if receipt.MessageID != work.MessageID || receipt.JobID != work.JobID || receipt.DeviceID != deviceID {
			t.Fatalf("retried work receipt identity mismatch: %+v", receipt)
		}
	case <-time.After(time.Second):
		t.Fatal("Master did not receive the retried work receipt")
	}
	found, err = journal.GetJSON(workKey, &retainedWork)
	if err != nil || found {
		t.Fatalf("Agent did not retire work inbox after correlated duplicate ACK: found=%t err=%v", found, err)
	}
}
