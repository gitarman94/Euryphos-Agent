package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

func TestAgentNATSBootstrapEnrollmentAgainstPinnedServer(t *testing.T) {
	binary := os.Getenv("EURYPHOS_NATS_SERVER_BIN")
	if binary == "" {
		t.Skip("EURYPHOS_NATS_SERVER_BIN is not set; CI runs this test against pinned NATS Server 2.15.3")
	}
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		t.Fatalf("pinned NATS server binary is unavailable or not executable: %v", err)
	}

	fixture := newAgentBrokerFixture(t, testAgentBrokerName, testAgentBrokerURI)
	dir := t.TempDir()
	serverCertificate := filepath.Join(dir, "broker.crt")
	serverPrivateKey := filepath.Join(dir, "broker.key")
	trustedRoots := filepath.Join(dir, "roots.pem")
	for path, data := range map[string][]byte{
		serverCertificate: fixture.chainPEM,
		serverPrivateKey:  fixture.keyPEM,
		trustedRoots:      fixture.rootPEM,
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	nativePort := reserveAgentNATSTestPort(t)
	websocketPort := reserveAgentNATSTestPort(t)
	nativeURL := fmt.Sprintf("nats://127.0.0.1:%d", nativePort)
	websocketURL := fmt.Sprintf("wss://127.0.0.1:%d", websocketPort)

	accountIssuer, err := nkeys.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	defer accountIssuer.Wipe()
	issuerPublicKey, err := accountIssuer.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	const (
		masterUsername = "euryphos-test-master"
		masterPassword = "test-only-master-password"
		bootstrapToken = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	)
	config := fmt.Sprintf(`listen: %q
websocket {
  listen: %q
  tls {
    cert_file: %q
    key_file: %q
    ca_file: %q
    verify: "optional"
    min_version: "1.3"
    curve_preferences: ["SecP384r1MLKEM1024"]
    timeout: 2
  }
}
authorization {
  timeout: 2
  users: [
    {
      user: %q
      password: %q
      permissions: {
        publish: { allow: ["$SYS._INBOX.>", "_INBOX.EURY.>"] }
        subscribe: { allow: ["$SYS.REQ.USER.AUTH", "euryphos.v1.bootstrap.enroll"] }
      }
    }
  ]
  auth_callout {
    issuer: %q
    auth_users: ["euryphos-test-master"]
  }
}
`, fmt.Sprintf("127.0.0.1:%d", nativePort),
		fmt.Sprintf("127.0.0.1:%d", websocketPort),
		serverCertificate, serverPrivateKey, trustedRoots,
		masterUsername, masterPassword, issuerPublicKey,
	)
	configPath := filepath.Join(dir, "nats.conf")
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	command := exec.Command(binary, "-c", configPath)
	var serverOutput bytes.Buffer
	command.Stdout = &serverOutput
	command.Stderr = &serverOutput
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan struct{})
	var serverErr error
	go func() {
		serverErr = command.Wait()
		close(serverDone)
	}()
	t.Cleanup(func() {
		_ = command.Process.Kill()
		<-serverDone
	})
	waitAgentNATSTestListener(t, fmt.Sprintf("127.0.0.1:%d", nativePort), serverDone, &serverErr, &serverOutput)
	waitAgentNATSTestListener(t, fmt.Sprintf("127.0.0.1:%d", websocketPort), serverDone, &serverErr, &serverOutput)

	master, err := nats.Connect(nativeURL,
		nats.UserInfo(masterUsername, masterPassword),
		nats.Timeout(3*time.Second),
		nats.NoReconnect(),
	)
	if err != nil {
		t.Fatalf("connect test Master responder to pinned broker: %v\n%s", err, serverOutput.String())
	}
	defer master.Close()

	calloutReceived := make(chan error, 1)
	authorizedPrefix := make(chan string, 1)
	bootstrapReceived := make(chan error, 1)
	calloutSubscription, err := master.Subscribe("$SYS.REQ.USER.AUTH", func(message *nats.Msg) {
		request, decodeErr := jwt.DecodeAuthorizationRequestClaims(string(message.Data))
		if decodeErr != nil {
			calloutReceived <- fmt.Errorf("decode NATS authorization request: %w", decodeErr)
			return
		}
		if request.Subject != issuerPublicKey ||
			request.Audience != "nats-authorization-request" ||
			request.Issuer != request.Server.ID ||
			!nkeys.IsValidPublicServerKey(request.Server.ID) {
			calloutReceived <- errors.New("NATS signed authorization request identity is invalid")
			return
		}
		prefix := request.ClientInformation.Name
		if request.ConnectOptions.Username != "euryphos-bootstrap" ||
			request.ConnectOptions.Password != bootstrapToken ||
			request.ConnectOptions.Name != prefix ||
			!strings.HasPrefix(prefix, "_INBOX.EURY.") ||
			request.TLS == nil || len(request.TLS.Certs) != 0 ||
			len(request.TLS.VerifiedChains) != 0 {
			calloutReceived <- errors.New("Agent bootstrap did not present the expected token, session prefix and certificate-free TLS state")
			return
		}
		if permission, permissionErr := agentNATSInboxPermission(prefix); permissionErr != nil ||
			permission != prefix+".*.*" {
			calloutReceived <- errors.New("Agent reply-inbox permission was not the exact request-mux pattern")
			return
		}

		claims := jwt.NewUserClaims(request.UserNkey)
		claims.Audience = "$G"
		claims.Expires = time.Now().Add(time.Minute).Unix()
		claims.Permissions.Pub.Allow.Add(agentNATSBootstrapSubject)
		claims.Permissions.Sub.Allow.Add(prefix + ".*.*")
		userJWT, encodeErr := claims.Encode(accountIssuer)
		if encodeErr != nil {
			calloutReceived <- fmt.Errorf("sign scoped Agent bootstrap JWT: %w", encodeErr)
			return
		}
		response := jwt.NewAuthorizationResponseClaims(request.UserNkey)
		response.Audience = request.Server.ID
		response.Expires = time.Now().Add(30 * time.Second).Unix()
		response.Jwt = userJWT
		responseJWT, encodeErr := response.Encode(accountIssuer)
		if encodeErr != nil {
			calloutReceived <- fmt.Errorf("sign NATS authorization response: %w", encodeErr)
			return
		}
		if respondErr := message.Respond([]byte(responseJWT)); respondErr != nil {
			calloutReceived <- fmt.Errorf("respond to NATS authorization callout: %w", respondErr)
			return
		}
		authorizedPrefix <- prefix
		calloutReceived <- nil
	})
	if err != nil {
		t.Fatalf("subscribe Master auth-callout responder: %v", err)
	}
	defer calloutSubscription.Unsubscribe()

	bootstrapSubscription, err := master.Subscribe(agentNATSBootstrapSubject, func(message *nats.Msg) {
		if message.Reply == "" {
			bootstrapReceived <- errors.New("Agent bootstrap request omitted its reply subject")
			return
		}
		var request natsBootstrapEnrollmentRequest
		if err := json.Unmarshal(message.Data, &request); err != nil {
			bootstrapReceived <- fmt.Errorf("decode Agent bootstrap payload: %w", err)
			return
		}
		if request.ProtocolVersion != natsBootstrapProtocolVersion ||
			request.Hostname != "agent-integration-01" ||
			request.OSFamily != "linux" ||
			request.OSVersion != "Debian 13" {
			bootstrapReceived <- fmt.Errorf("unexpected Agent bootstrap payload: %+v", request)
			return
		}
		prefix := ""
		select {
		case prefix = <-authorizedPrefix:
		case <-time.After(2 * time.Second):
			bootstrapReceived <- errors.New("Agent bootstrap authorization session was not registered")
			return
		}
		parts := strings.Split(message.Reply, ".")
		if len(parts) != 5 || strings.Join(parts[:3], ".") != prefix ||
			!agentNATSInboxSuffix.MatchString(strings.Join(parts[3:], ".")) {
			bootstrapReceived <- errors.New("Agent bootstrap reply was not sent to its exact private request-mux inbox")
			return
		}
		if err := message.Respond([]byte(`{"protocol_version":1,"status":"approved","device_id":"3d2f1e5a-4b6c-4d8e-9f10-112233445566","device_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`)); err != nil {
			bootstrapReceived <- fmt.Errorf("respond to Agent bootstrap request: %w", err)
			return
		}
		bootstrapReceived <- nil
	})
	if err != nil {
		t.Fatalf("subscribe Master NATS bootstrap handler: %v", err)
	}
	defer bootstrapSubscription.Unsubscribe()
	if err := master.FlushTimeout(2 * time.Second); err != nil {
		t.Fatalf("activate test Master subscriptions: %v", err)
	}

	caFile := writeBrokerCAFile(t, fixture.rootPEM)
	agentConfig := AgentNATSConfig{
		URL:              websocketURL,
		ServerName:       testAgentBrokerName,
		CAFile:           caFile,
		DeploymentID:     testAgentDeployment,
		BrokerIdentities: []string{testAgentBrokerURI},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := requestNATSBootstrapEnrollment(
		ctx, agentConfig, bootstrapToken, "agent-integration-01", "linux", "Debian 13",
	)
	if err != nil {
		t.Fatalf("actual Agent NATS bootstrap enrollment helper failed: %v\nNATS output:\n%s", err, serverOutput.String())
	}
	if result.Status != "approved" ||
		result.DeviceID != "3d2f1e5a-4b6c-4d8e-9f10-112233445566" ||
		result.DeviceToken != strings.Repeat("a", 64) {
		t.Fatalf("unexpected decoded enrollment response: %+v", result)
	}
	select {
	case err := <-calloutReceived:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Master auth-callout responder did not receive the Agent session")
	}
	select {
	case err := <-bootstrapReceived:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Master bootstrap handler did not receive the Agent enrollment request")
	}
}

func reserveAgentNATSTestPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func waitAgentNATSTestListener(t *testing.T, address string, done <-chan struct{}, serverErr *error, output *bytes.Buffer) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = connection.Close()
			return
		}
		select {
		case <-done:
			t.Fatalf("pinned NATS server exited before listening: %v\n%s", *serverErr, output.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("pinned NATS listener %s did not start: %v\n%s", address, err, output.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}
