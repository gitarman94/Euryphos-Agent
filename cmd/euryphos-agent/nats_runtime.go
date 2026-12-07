package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
)

const (
	agentNATSJobResultTimeout      = 5 * time.Second
	agentNATSConnectAttemptTimeout = 15 * time.Second
	agentNATSReconnectInitialDelay = time.Second
	agentNATSReconnectMaximumDelay = 30 * time.Second
	agentNATSShutdownTimeout = 5 * time.Second
)

var agentNATSRuntimeEnvironmentKeys = []string{
	"EURYPHOS_AGENT_NATS_URL",
	"EURYPHOS_AGENT_NATS_SERVER_NAME",
	"EURYPHOS_AGENT_NATS_CA_FILE",
	"EURYPHOS_AGENT_NATS_DEPLOYMENT_ID",
	"EURYPHOS_AGENT_NATS_BROKER_IDENTITIES",
}

// agentNATSRuntime owns one long-lived certificate-authenticated connection.
// The NATS client performs socket reconnects; this supervisor retries startup
// and recreates a connection if the client eventually closes permanently.
type agentNATSRuntime struct {
	client *Client
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu        sync.RWMutex
	connected bool
	lastError string
	conn      *nats.Conn

	closeOnce sync.Once
}

func natsRuntimeConfigured() bool {
	for _, key := range agentNATSRuntimeEnvironmentKeys {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return true
		}
	}
	return false
}

func startAgentNATSRuntime(parent context.Context, client *Client) (*agentNATSRuntime, error) {
	if parent == nil {
		return nil, errors.New("Agent NATS runtime context is required")
	}
	if client == nil {
		return nil, errors.New("Agent client is required for NATS runtime")
	}
	if !natsRuntimeConfigured() {
		return nil, nil
	}
	if _, err := agentNATSDeviceConfigFromEnvironment(client.cfg); err != nil {
		return nil, fmt.Errorf("validate persistent Agent NATS configuration: %w", err)
	}

	ctx, cancel := context.WithCancel(parent)
	runtime := &agentNATSRuntime{
		client: client,
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go runtime.run()
	return runtime, nil
}

func (r *agentNATSRuntime) run() {
	defer close(r.done)
	backoff := agentNATSReconnectInitialDelay
	for r.ctx.Err() == nil {
		config, err := agentNATSDeviceConfigFromEnvironment(r.client.cfg)
		if err == nil {
			var hasCertificate bool
			_, hasCertificate, err = inspectProtectedIdentityFile(
				r.client.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes,
			)
			if err == nil && !hasCertificate {
				err = errors.New("waiting for the Server-issued endpoint device certificate")
			}
		}
		if err != nil {
			r.setState(false, err, nil)
			if !waitAgentNATSBackoff(r.ctx, backoff) {
				return
			}
			backoff = nextAgentNATSBackoff(backoff)
			continue
		}

		connectCtx, cancel := context.WithTimeout(r.ctx, agentNATSConnectAttemptTimeout)
		statusEvents := make(chan bool, 16)
		closed := make(chan struct{})
		var closedOnce sync.Once
		emitStatus := func(connected bool) {
			select {
			case statusEvents <- connected:
			default:
			}
		}
		connection, _, connectErr := connectAgentNATS(
			connectCtx, config, "",
			nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
				r.setError(err)
				emitStatus(false)
				if err != nil {
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: connection lost; reconnecting:", err)
				} else {
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: connection lost; reconnecting")
				}
			}),
			nats.ReconnectHandler(func(*nats.Conn) {
				emitStatus(true)
				fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: device certificate session reconnected")
			}),
			nats.ClosedHandler(func(*nats.Conn) {
				closedOnce.Do(func() { close(closed) })
			}),
		)
		cancel()
		var workSubscription *nats.Subscription
		if connectErr == nil && r.client.journal != nil {
			if !validNATSBootstrapDeviceID(r.client.cfg.DeviceID) {
				connectErr = errors.New("Agent NATS work subscription requires a canonical device UUID")
			} else {
				workSubject := "euryphos.v1.devices." + r.client.cfg.DeviceID + ".work.available"
				workSubscription, connectErr = connection.Subscribe(workSubject, func(message *nats.Msg) {
					if err := r.client.receiveNATSWorkAvailable(connection, message); err != nil {
						fmt.Fprintln(os.Stderr, "Euryphos Agent NATS work notification:", err)
					}
				})
				if connectErr == nil {
					connectErr = connection.FlushTimeout(2 * time.Second)
				}
			}
			if connectErr != nil {
				if workSubscription != nil {
					_ = workSubscription.Unsubscribe()
				}
				connection.Close()
				connectErr = fmt.Errorf("activate device-scoped NATS work subscription: %w", connectErr)
			}
		}
		if connectErr != nil {
			r.setState(false, connectErr, nil)
			if !waitAgentNATSBackoff(r.ctx, backoff) {
				return
			}
			backoff = nextAgentNATSBackoff(backoff)
			continue
		}

		backoff = agentNATSReconnectInitialDelay
		r.setState(connection.IsConnected(), nil, connection)
		fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: device certificate session connected")
	connectionLoop:
		for {
			select {
			case <-r.ctx.Done():
				r.setState(false, nil, connection)
				fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: draining authenticated session")
				if err := drainAgentNATSConnection(connection); err != nil {
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: graceful drain:", err)
				} else {
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: authenticated session closed cleanly")
				}
				return
			case connected := <-statusEvents:
				r.setConnected(connection, connected)
			case <-closed:
				break connectionLoop
			}
		}
		r.setState(false, errors.New("NATS client connection closed; reconnecting"), connection)
		connection.Close()
		r.clearConnection(connection)
		if r.ctx.Err() != nil {
			return
		}
		if !waitAgentNATSBackoff(r.ctx, backoff) {
			return
		}
		backoff = nextAgentNATSBackoff(backoff)
	}
}

func (r *agentNATSRuntime) setState(connected bool, err error, connection *nats.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if connection != nil && r.conn != nil && r.conn != connection {
		return
	}
	if connection != nil {
		r.conn = connection
	}
	r.connected = connected
	if err != nil {
		r.lastError = err.Error()
	} else if connected {
		r.lastError = ""
	}
}

func (r *agentNATSRuntime) clearConnection(connection *nats.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conn == connection {
		r.conn = nil
		r.connected = false
	}
}

func (r *agentNATSRuntime) setConnected(connection *nats.Conn, connected bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conn != connection {
		return
	}
	r.connected = connected
	if connected {
		r.lastError = ""
	}
}

func (r *agentNATSRuntime) setError(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	r.lastError = err.Error()
	r.mu.Unlock()
}

// Request sends a request/reply message on the persistent device-authenticated
// session. Callers must provide an exact device-owned subject and a bounded
// context; a disconnect or lost reply is a caller-visible failure.
func (r *agentNATSRuntime) Request(ctx context.Context, subject string, payload []byte) ([]byte, error) {
	if r == nil || ctx == nil {
		return nil, errors.New("Agent NATS request runtime and context are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	connection := r.conn
	connected := r.connected
	r.mu.RUnlock()
	if !connected || connection == nil || !connection.IsConnected() {
		return nil, errors.New("Agent NATS session is not connected")
	}
	if r.client == nil || !agentNATSResultUUIDPattern.MatchString(r.client.cfg.DeviceID) ||
		subject != "euryphos.v1.devices."+r.client.cfg.DeviceID+".results" {
		return nil, errors.New("Agent NATS request subject is outside the device result permission")
	}
	if len(payload) == 0 || len(payload) > agentNATSJobResultMaxBytes {
		return nil, errors.New("Agent NATS request payload is empty or oversized")
	}
	message := nats.NewMsg(subject)
	message.Data = append([]byte(nil), payload...)
	response, err := connection.RequestMsgWithContext(ctx, message)
	if err != nil {
		return nil, fmt.Errorf("NATS request/reply failed: %w", err)
	}
	if response == nil || len(response.Data) == 0 {
		return nil, errors.New("NATS request/reply returned an empty application response")
	}
	return append([]byte(nil), response.Data...), nil
}

func (r *agentNATSRuntime) Ready() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.connected && r.conn != nil && r.conn.IsConnected()
}

func (r *agentNATSRuntime) LastError() string {
	if r == nil {
		return "Agent NATS runtime is not configured"
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastError
}

func (r *agentNATSRuntime) WaitReady(ctx context.Context) error {
	if r == nil {
		return errors.New("Agent NATS runtime is not configured")
	}
	if ctx == nil {
		return errors.New("Agent NATS readiness context is required")
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if r.Ready() {
			return nil
		}
		select {
		case <-ctx.Done():
			lastError := r.LastError()
			if lastError != "" {
				return fmt.Errorf("%w (last NATS error: %s)", ctx.Err(), lastError)
			}
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (r *agentNATSRuntime) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(r.cancel)
	select {
	case <-r.done:
		return nil
	case <-time.After(agentNATSShutdownTimeout + time.Second):
		return errors.New("Agent NATS runtime did not stop before the shutdown deadline")
	}
}

func drainAgentNATSConnection(connection *nats.Conn) error {
	if connection == nil {
		return nil
	}
	// The current runtime has no business subscriptions or queued publishes.
	// If the broker is already unavailable, close the reconnecting client
	// directly rather than asking NATS to drain a socket that does not exist.
	if !connection.IsConnected() {
		connection.Close()
		return nil
	}
	finished := make(chan error, 1)
	go func() { finished <- connection.Drain() }()
	timer := time.NewTimer(agentNATSShutdownTimeout)
	defer timer.Stop()
	select {
	case err := <-finished:
		if err != nil {
			disconnected := !connection.IsConnected()
			connection.Close()
			if disconnected {
				return nil
			}
			return fmt.Errorf("drain Agent NATS connection: %w", err)
		}
		return nil
	case <-timer.C:
		connection.Close()
		return errors.New("Agent NATS graceful drain timed out; connection was closed")
	}
}

func waitAgentNATSBackoff(ctx context.Context, delay time.Duration) bool {
	if ctx == nil {
		return false
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextAgentNATSBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return agentNATSReconnectInitialDelay
	}
	next := current * 2
	if next > agentNATSReconnectMaximumDelay {
		return agentNATSReconnectMaximumDelay
	}
	return next
}

func sleepAgentContext(ctx context.Context, delay time.Duration) bool {
	if ctx == nil {
		return false
	}
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
