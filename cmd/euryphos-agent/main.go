package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/agentstate"
)

type PendingJobProgress struct {
	MessageID string `json:"message_id"`
	Sequence  uint64 `json:"sequence"`
	Stage     string `json:"stage"`
	Message   string `json:"message"`
}

type PendingJob struct {
	ID                  string              `json:"id"`
	ClaimID             string              `json:"claim_id"`
	Action              string              `json:"action"`
	Attempt             int                 `json:"attempt"`
	Payload                   map[string]any       `json:"payload,omitempty"`
	AcceptanceID              string               `json:"acceptance_id,omitempty"`
	AcceptedAt                string               `json:"accepted_at,omitempty"`
	Phase               string              `json:"phase"`
	Status              string              `json:"status,omitempty"`
	Result              map[string]any      `json:"result,omitempty"`
	Error               string              `json:"error,omitempty"`
	NATSResultMessageID string              `json:"nats_result_message_id,omitempty"`
	NATSStartMessageID  string              `json:"nats_start_message_id,omitempty"`
	HeartbeatSequence   uint64              `json:"heartbeat_sequence,omitempty"`
	ProgressSequence    uint64              `json:"progress_sequence,omitempty"`
	PendingProgress     []PendingJobProgress `json:"pending_progress,omitempty"`
}

type ForceCancelTombstone struct {
	Message agentNATSJobForceCancelMessage `json:"message"`
	PersistedAt time.Time `json:"persisted_at"`
}

var errAgentForceCancelRequested = errors.New("Agent Force cancel requested")

type ClaimTombstone struct {
	JobID         string    `json:"job_id"`
	ClaimID       string    `json:"claim_id"`
	Phase         string    `json:"phase"`
	JournalAction string    `json:"journal_action"`
	CreatedAt     time.Time `json:"created_at"`
}

type HTTPStatusError struct {
	StatusCode int
	Path       string
	Code       string
}

// Error returns the Agent configuration validation error.
func (e *HTTPStatusError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("server returned HTTP %d for %s: %s", e.StatusCode, e.Path, e.Code)
	}
	return fmt.Sprintf("server returned HTTP %d for %s", e.StatusCode, e.Path)
}

type Config struct {
	bootstrapToken           string
	ServerURL                string        `json:"server_url"`
	AgentAPIURL              string        `json:"agent_api_url,omitempty"`
	ServerCAFile             string        `json:"server_ca_file,omitempty"`
	AllowInsecureHTTP        bool          `json:"allow_insecure_http"`
	DeviceID                 string        `json:"device_id"`
	DeviceToken              string        `json:"device_token"`
	DevicePrivateKeyFile     string        `json:"device_private_key_file,omitempty"`
	DeviceCSRFile            string        `json:"device_csr_file,omitempty"`
	DeviceCertificateFile    string        `json:"device_certificate_file,omitempty"`
	IntervalSeconds          int           `json:"interval_seconds"`
	InventoryIntervalSeconds int           `json:"inventory_interval_seconds"`
	RandomStaggerSeconds      int           `json:"random_stagger_seconds"`
	JobTimeoutSeconds        int           `json:"job_timeout_seconds"`
	Privacy                  PrivacyConfig `json:"privacy"`
	PendingJob               *PendingJob   `json:"pending_job,omitempty"`
	NATSClaimRequestID       string        `json:"nats_claim_request_id,omitempty"`
}

type PrivacyConfig struct {
	// GPS collection remains a local opt-in and defaults to false.
	// Server policy must never override this setting.
	GPSCollectionEnabled bool `json:"gps_collection_enabled"`
}
type Client struct {
	jobStateMu                  sync.Mutex
	activeJobMu                 sync.Mutex
	activeJobID                 string
	activeJobClaim               string
	activeJobCancel              context.CancelCauseFunc
	cfg                         Config
	http                        *http.Client
	agentHTTP                   *http.Client
	agentCRLHTTP                *http.Client
	// serverCRLRefreshOverride is an in-package test seam for legacy mTLS
	// fixtures. Production clients leave it nil and enforce the signed CRL.
	serverCRLRefreshOverride    func(context.Context) error
	serverCRLMu                 sync.Mutex
	lastServerCRLRefresh        time.Time
	configPath                  string
	journal                     *agentstate.Journal
	nextInventoryAt             time.Time
	lastDeviceCertificateAttempt time.Time
	natsBootstrapEnrollment     bool
	heartbeatPayload            map[string]any
	natsWorkWake                 chan struct{}
	natsRuntime                 *agentNATSRuntime
	// deviceHeartbeatNATSOverride is a unit-test seam; production always uses the NATS runtime.
	deviceHeartbeatNATSOverride func(context.Context, map[string]any) error
	// jobAcceptanceNATSOverride is an explicit test seam; production uses NATS request/reply.
	jobAcceptanceNATSOverride func(context.Context, *Client, *PendingJob) error
	// jobStartedNATSOverride is an explicit test seam; production uses NATS request/reply.
	jobStartedNATSOverride func(context.Context, *Client, *PendingJob) error
	// jobClaimNATSOverride is a test seam; production claims only over NATS.
	jobClaimNATSOverride func(context.Context, *Client) (*PendingJob, error)
	// inventoryNATSOverride is a test seam; production inventory is journaled and sent over NATS.
	inventoryNATSOverride func(context.Context, *Client, PendingInventoryUpload) error
	deviceCertificateRotationHTTPClient func(Config) (*http.Client, error)
	deviceCertificateRotationNATSCheck   func(context.Context) error
}

// agentVersion is set by release builds with -ldflags. Source builds remain identifiable as dev.
var agentVersion = "dev"

// validateServerURL validates the configured Server URL.
func validateServerURL(raw string, _ bool) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return errors.New("server URL must be an absolute HTTPS URL without surrounding whitespace")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse server URL: %w", err)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return errors.New("server URL must include a host")
	}
	if parsed.User != nil || parsed.Opaque != "" || (parsed.Path != "" && parsed.Path != "/") ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return errors.New("server URL must not contain credentials, a path, query, or fragment")
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		return errors.New("unencrypted HTTP is not supported; configure the Euryphos Server with HTTPS")
	default:
		return errors.New("server URL must use HTTPS")
	}
}

const maxServerCABundleBytes = 1 << 20

// loadServerCAPool loads the trusted Server certificate authorities.
func loadServerCAPool(path string) (*x509.CertPool, error) {
	if path == "" || strings.TrimSpace(path) != path {
		return nil, errors.New("server CA bundle path must be non-empty and contain no surrounding whitespace")
	}
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect server CA bundle: %w", err)
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 || !linkInfo.Mode().IsRegular() {
		return nil, errors.New("server CA bundle must be a regular non-symlink file")
	}
	if linkInfo.Size() <= 0 || linkInfo.Size() > maxServerCABundleBytes {
		return nil, fmt.Errorf("server CA bundle size must be between 1 byte and %d bytes", maxServerCABundleBytes)
	}
	if runtime.GOOS != "windows" && linkInfo.Mode().Perm()&0022 != 0 {
		return nil, errors.New("server CA bundle must not be group-writable or world-writable")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open server CA bundle: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect opened server CA bundle: %w", err)
	}
	if !os.SameFile(linkInfo, openedInfo) {
		return nil, errors.New("server CA bundle changed while it was being opened")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxServerCABundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read server CA bundle: %w", err)
	}
	if len(data) == 0 || len(data) > maxServerCABundleBytes {
		return nil, fmt.Errorf("server CA bundle size must be between 1 byte and %d bytes", maxServerCABundleBytes)
	}

	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		// A machine without an accessible system store can still use an
		// explicitly provisioned enterprise root bundle.
		roots = x509.NewCertPool()
	}
	remaining := data
	count := 0
	for {
		remaining = bytes.TrimSpace(remaining)
		if len(remaining) == 0 {
			break
		}
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN ")) {
			return nil, errors.New("server CA bundle contains invalid or trailing non-PEM data")
		}
		block, rest := pem.Decode(remaining)
		if block == nil {
			return nil, errors.New("server CA bundle contains invalid or trailing non-PEM data")
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("server CA bundle may contain only PEM CERTIFICATE blocks")
		}
		certificates, parseErr := x509.ParseCertificates(block.Bytes)
		if parseErr != nil || len(certificates) != 1 {
			return nil, errors.New("server CA bundle contains an invalid certificate")
		}
		certificate := certificates[0]
		if !certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("server CA bundle certificate %q is not a valid CA signing certificate", certificate.Subject.String())
		}
		roots.AddCert(certificate)
		count++
		remaining = rest
	}
	if count == 0 {
		return nil, errors.New("server CA bundle contains no CA certificates")
	}
	return roots, nil
}

// newHTTPClient creates an HTTP client with the default Agent TLS settings.
func newHTTPClient() *http.Client {
	return newHTTPClientWithRoots(nil)
}

// newHTTPClientWithRoots creates an HTTP client using the supplied root certificates.
func newHTTPClientWithRoots(roots *x509.CertPool) *http.Client {
	client := &http.Client{
		Timeout: 20 * time.Second,
		// The agent API is a fixed base URL. Never forward device credentials
		// through redirects, including same-host HTTPS-to-HTTP downgrades.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	// The browser HTTPS ingress uses the compatibility hybrid group.
	// Apply this profile even when system roots are used; a nil RootCAs
	// intentionally retains the operating system trust store.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		RootCAs:          roots,
	}
	client.Transport = transport
	return client
}

// newHTTPClientWithCAFile creates an HTTP client using a CA certificate file.
func newHTTPClientWithCAFile(path string) (*http.Client, error) {
	if path == "" {
		return newHTTPClient(), nil
	}
	roots, err := loadServerCAPool(path)
	if err != nil {
		return nil, err
	}
	return newHTTPClientWithRoots(roots), nil
}

// normalizeJobTimeoutSeconds normalizes the configured job timeout to its supported range.
func normalizeJobTimeoutSeconds(value int) int {
	const defaultSeconds = 4 * 60 * 60
	if value < 60 || value > 24*60*60 {
		return defaultSeconds
	}
	return value
}

// main starts the Euryphos Agent service.
func main() {
	configPath := flag.String("config", defaultConfigPath(), "agent configuration file")
	enrollOnce := flag.Bool("enroll-once", false, "enroll this endpoint once using a temporary deployment bootstrap credential")
	natsBootstrap := flag.Bool("nats-bootstrap", false, "use the explicitly configured NATS WSS transport for this one-time enrollment")
	natsAuthCheck := flag.Bool("nats-auth-check", false, "verify the issued device certificate and device-scoped NATS permissions without enabling routine messaging")
	natsRuntimeCheck := flag.Bool("nats-runtime-check", false, "start the persistent certificate-authenticated NATS runtime and verify readiness/shutdown")
	flag.Parse()
	serviceCtx, stopService := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopService()
	if *natsBootstrap && !*enrollOnce {
		fatal("--nats-bootstrap can only be used together with --enroll-once")
	}
	if *natsAuthCheck && (*natsBootstrap || *enrollOnce || *natsRuntimeCheck) {
		fatal("--nats-auth-check cannot be combined with enrollment or runtime-check flags")
	}
	if *natsRuntimeCheck && (*natsBootstrap || *enrollOnce) {
		fatal("--nats-runtime-check cannot be combined with enrollment flags")
	}
	cfg := Config{ServerURL: os.Getenv("EURYPHOS_SERVER_URL"), AgentAPIURL: os.Getenv("EURYPHOS_AGENT_API_URL"),
		IntervalSeconds: 30, InventoryIntervalSeconds: 900, RandomStaggerSeconds: defaultRandomStaggerSeconds, JobTimeoutSeconds: 4 * 60 * 60}
	if b, e := os.ReadFile(*configPath); e == nil {
		_ = json.Unmarshal(b, &cfg)
	}
	if *enrollOnce {
		cfg.bootstrapToken = strings.TrimSpace(os.Getenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN"))
		_ = os.Unsetenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN")
	}
	if cfg.ServerURL == "" {
		fatal("EURYPHOS_SERVER_URL or config server_url is required")
	}
	if cfg.AgentAPIURL == "" {
		cfg.AgentAPIURL = strings.TrimSpace(os.Getenv("EURYPHOS_AGENT_API_URL"))
	}
	cfg.ServerURL = strings.TrimRight(cfg.ServerURL, "/")
	if err := validateServerURL(cfg.ServerURL, cfg.AllowInsecureHTTP); err != nil {
		fatal("Invalid server URL: " + err.Error())
	}
	if cfg.AgentAPIURL != "" {
		cfg.AgentAPIURL = strings.TrimRight(cfg.AgentAPIURL, "/")
		if err := validateAgentMTLSURLs(cfg.ServerURL, cfg.AgentAPIURL); err != nil {
			fatal("Invalid dedicated Agent mTLS configuration: " + err.Error())
		}
	}
	if cfg.IntervalSeconds < 5 {
		cfg.IntervalSeconds = 30
	}
	if cfg.InventoryIntervalSeconds < 60 {
		cfg.InventoryIntervalSeconds = 900
	}
	if cfg.RandomStaggerSeconds < 0 || cfg.RandomStaggerSeconds > maxRandomStaggerSeconds {
		fatal("random_stagger_seconds must be between 0 and the maximum representable duration in seconds")
	}
	cfg.JobTimeoutSeconds = normalizeJobTimeoutSeconds(cfg.JobTimeoutSeconds)
	staggerWindow := time.Duration(cfg.RandomStaggerSeconds) * time.Second
	initialDelay, err := agentStartupDelay(*enrollOnce, staggerWindow)
	if err != nil {
		fatal("Could not generate randomized Agent startup/enrollment delay: " + err.Error())
	}
	if initialDelay > 0 && !sleepAgentContext(serviceCtx, initialDelay) {
		return
	}
	httpClient, err := newHTTPClientWithCAFile(cfg.ServerCAFile)
	if err != nil {
		fatal("Invalid server CA trust configuration: " + err.Error())
	}
	c := &Client{cfg: cfg, http: httpClient, configPath: *configPath, natsBootstrapEnrollment: *natsBootstrap, natsWorkWake: make(chan struct{}, 1)}
	if *natsAuthCheck {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := c.verifyNATSDeviceAuthorization(ctx); err != nil {
			fatal("NATS device authentication/authorization check failed: " + err.Error())
		}
		fmt.Println("Euryphos Agent device certificate authenticated; own-device NATS permissions verified.")
		return
	}
	if *natsRuntimeCheck {
		if cfg.DeviceID == "" || cfg.DeviceToken == "" {
			fatal("--nats-runtime-check requires an enrolled device identity")
		}
		ctx, cancel := context.WithTimeout(serviceCtx, 25*time.Second)
		defer cancel()
		runtime, err := startAgentNATSRuntime(ctx, c)
		if err != nil {
			fatal("Could not start Agent NATS runtime: " + err.Error())
		}
		if runtime == nil {
			fatal("NATS runtime settings are not configured")
		}
		if err := runtime.WaitReady(ctx); err != nil {
			_ = runtime.Close()
			fatal("Agent NATS runtime did not become ready: " + err.Error())
		}
		if !sleepAgentContext(ctx, 250*time.Millisecond) || !runtime.Ready() {
			_ = runtime.Close()
			fatal("Agent NATS runtime did not remain connected after startup")
		}
		if err := runtime.Close(); err != nil {
			fatal("Agent NATS runtime did not shut down cleanly: " + err.Error())
		}
		fmt.Println("Euryphos Agent NATS runtime connected and shut down cleanly.")
		return
	}
	if *enrollOnce {
		if cfg.DeviceID != "" {
			if !*natsBootstrap {
				fatal("This endpoint already has a device identity; use the existing agent installation or purge it before enrolling as a new device.")
			}
			if err := c.resumeNATSBootstrapCertificate(*configPath); err != nil {
				fatal("NATS certificate enrollment recovery failed: " + err.Error())
			}
			return
		}
		if err := c.enroll(*configPath); err != nil {
			fatal("Initial enrollment failed: " + err.Error())
		}
		return
	}
	if cfg.DeviceID == "" || cfg.DeviceToken == "" {
		fatal("Device credentials are missing. Run the installer with the deployment Agent bootstrap credential.")
	}
	journal, err := openAgentStateJournal(*configPath)
	if err != nil {
		fatal("Could not open encrypted local Agent state: " + err.Error())
	}
	c.journal = journal
	defer c.journal.Close()
	if err := c.journal.Delete("instruction_signing.trust"); err != nil {
		fatal("Could not remove obsolete delivery-expiry signer trust state: " + err.Error())
	}
	if err := loadPendingJobFromJournal(c); err != nil {
		fatal("Could not recover encrypted local Agent state: " + err.Error())
	}
	if err := ensureEndpointDeviceIdentity(*configPath, &c.cfg); err != nil {
		fatal("Endpoint device identity preparation failed: " + err.Error())
	}
	if err := c.persistAgentConfig(); err != nil {
		fatal("Could not persist endpoint device identity paths: " + err.Error())
	}
	if !natsRuntimeConfigured() {
		fatal("NATS broker settings are required for routine Agent operation; HTTPS device-management fallback is disabled.")
	}
	natsRuntime, err := startAgentNATSRuntime(serviceCtx, c)
	if err != nil {
		fatal("Could not configure Agent NATS runtime: " + err.Error())
	}
	if natsRuntime == nil {
		fatal("NATS runtime is required for routine Agent operation")
	}
	c.natsRuntime = natsRuntime
	defer func() {
		if err := natsRuntime.Close(); err != nil {
			fmt.Fprintln(os.Stderr, "Euryphos Agent NATS shutdown:", err)
		}
	}()
	fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: waiting for certificate-authenticated device session")
	if err := natsRuntime.WaitReady(serviceCtx); err != nil {
		_ = natsRuntime.Close()
		fatal("Agent NATS session did not become ready; routine check-in will not start: " + err.Error())
	}
	fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: certificate-authenticated device session ready")
	c.scheduleNextInventory()
	interval := time.Duration(c.cfg.IntervalSeconds) * time.Second
	var consecutiveFailures uint32
	for {
		if serviceCtx.Err() != nil {
			return
		}
		ctx, cancel := context.WithTimeout(serviceCtx, time.Duration(c.cfg.JobTimeoutSeconds)*time.Second)
		cycleErr := c.cycle(ctx)
		cancel()
		if cycleErr == nil {
			consecutiveFailures = 0
			// Independently jitter each routine check-in while capping the
			// added delay at 25% of the configured heartbeat interval.
			checkinDelay, delayErr := randomizedCheckinDelay(interval, staggerWindow)
			if delayErr != nil {
				fmt.Fprintln(os.Stderr, "Euryphos agent: check-in jitter unavailable:", delayErr)
				checkinDelay = interval
			}
			if !sleepAgentContextOrNATSWork(serviceCtx.Done(), c.natsWorkWake, checkinDelay) {
				return
			}
			continue
		}
		if serviceCtx.Err() != nil {
			return
		}
		fmt.Fprintln(os.Stderr, "Euryphos agent:", cycleErr)
		retryDelay, delayErr := randomizedRetryDelay(interval, staggerWindow, consecutiveFailures)
		if delayErr != nil {
			fmt.Fprintln(os.Stderr, "Euryphos agent: secure retry jitter unavailable:", delayErr)
			retryDelay = interval
		}
		if consecutiveFailures < ^uint32(0) {
			consecutiveFailures++
		}
		if !sleepAgentContext(serviceCtx, retryDelay) {
			return
		}
	}
}
// enroll enrolls the Agent and stores its issued device identity.
func (c *Client) enroll(path string) error {
	bootstrapToken := ""
	if c != nil {
		bootstrapToken = c.cfg.bootstrapToken
		c.cfg.bootstrapToken = ""
	}
	if bootstrapToken == "" {
		bootstrapToken = strings.TrimSpace(os.Getenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN"))
	}
	_ = os.Unsetenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN")
	defer func() { bootstrapToken = "" }()

	if len(bootstrapToken) < 32 || len(bootstrapToken) > 256 {
		return errors.New("EURYPHOS_AGENT_BOOTSTRAP_TOKEN must contain 32 to 256 characters; supply it temporarily through the installer")
	}
	if c == nil || path == "" || (!c.natsBootstrapEnrollment && c.http == nil) {
		return errors.New("Agent enrollment transport and configuration path are required")
	}

	sys := systemInfo()
	osFamily := runtime.GOOS
	if osFamily == "darwin" {
		osFamily = "macos"
	}
	hostname, _ := sys["hostname"].(string)
	osVersion, _ := sys["os_version"].(string)

	var deviceID, deviceToken string
	if c.natsBootstrapEnrollment {
		result, err := requestNATSBootstrapEnrollmentFromEnvironment(
			bootstrapToken, hostname, osFamily, osVersion,
		)
		if err != nil {
			return fmt.Errorf("restricted Agent NATS bootstrap enrollment failed: %w", err)
		}
		deviceID, deviceToken = result.DeviceID, result.DeviceToken
	} else {
		body := map[string]any{
			"hostname": hostname,
			"os_family": osFamily,
			"os_version": osVersion,
		}
		var out struct {
			DeviceID    string `json:"device_id"`
			DeviceToken string `json:"device_token"`
			Status      string `json:"status"`
		}
		err := c.request(context.Background(), http.MethodPost, "/api/v1/enrollment", body, &out, bootstrapToken)
		bootstrapToken = ""
		if err != nil {
			return fmt.Errorf("restricted Agent bootstrap enrollment failed: %w", err)
		}
		if !validEndpointDeviceID(out.DeviceID) || strings.TrimSpace(out.DeviceToken) == "" ||
			len(out.DeviceToken) > 256 || out.Status != "approved" {
			return errors.New("Server returned an incomplete or non-approved restricted enrollment response")
		}
		deviceID, deviceToken = out.DeviceID, out.DeviceToken
	}

	c.cfg.DeviceID = deviceID
	c.cfg.DeviceToken = deviceToken
	if err := saveConfig(path, c.cfg); err != nil {
		return fmt.Errorf("device enrolled but its unique device credential could not be saved: %w", err)
	}
	if err := ensureEndpointDeviceIdentity(path, &c.cfg); err != nil {
		return fmt.Errorf("device was enrolled but local endpoint key/CSR preparation failed: %w", err)
	}
	if err := saveConfig(path, c.cfg); err != nil {
		return fmt.Errorf("device was enrolled and key/CSR were prepared, but identity paths could not be saved: %w", err)
	}
	if c.natsBootstrapEnrollment && runtime.GOOS == "linux" {
		if err := c.ensureNATSBootstrapDeviceCertificate(bootstrapToken); err != nil {
			return fmt.Errorf("device was enrolled and its local key/CSR were saved, but NATS certificate issuance failed: %w", err)
		}
	} else if c.natsBootstrapEnrollment {
		fmt.Fprintln(os.Stderr, "Euryphos Agent: NATS certificate issuance is deferred until protected native key storage is supported on this platform")
	}
	bootstrapToken = ""
	fmt.Println("Enrolled as", c.cfg.DeviceID, "(approved)")
	return nil
}
// cycle runs one Agent inventory and work-processing cycle.
func (c *Client) cycle(ctx context.Context) error {
	if c.cfg.AgentAPIURL != "" {
		if runtime.GOOS != "linux" {
			return errors.New("dedicated device mTLS transport is currently supported only on Linux endpoints")
		}
		if c.cfg.DeviceCertificateFile == "" {
			return errors.New("dedicated device mTLS transport requires a configured endpoint certificate path")
		}
		_, hasCertificate, inspectErr := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
		if inspectErr != nil {
			return fmt.Errorf("inspect required endpoint mTLS certificate: %w", inspectErr)
		}
		if !hasCertificate {
			if c.lastDeviceCertificateAttempt.IsZero() || time.Since(c.lastDeviceCertificateAttempt) >= 5*time.Minute {
				c.lastDeviceCertificateAttempt = time.Now()
				if err := c.ensureEndpointDeviceCertificate(ctx); err != nil {
					return fmt.Errorf("dedicated mTLS is enabled and bearer fallback is disabled; endpoint certificate is not yet available: %w", err)
				}
			}
			_, hasCertificate, inspectErr = inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
			if inspectErr != nil {
				return fmt.Errorf("inspect issued endpoint mTLS certificate: %w", inspectErr)
			}
			if !hasCertificate {
				return errors.New("dedicated mTLS is enabled; waiting for administrator approval and certificate issuance; bearer fallback is disabled")
			}
		}
	}
	if runtime.GOOS == "linux" && c.cfg.AgentAPIURL != "" {
		if err := c.reconcileEndpointDeviceCertificateRotation(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "Euryphos endpoint certificate rotation:", err)
		}
	}
	if err := c.sendDeviceHeartbeat(ctx); err != nil {
		return fmt.Errorf("device check-in over NATS failed: %w", err)
	}
	if err := c.reconcileCancellationTombstones(ctx); err != nil {
		return fmt.Errorf("reconcile retired job claims before ordinary work: %w", err)
	}
	if err := c.reconcileForceCancellations(ctx); err != nil {
		return fmt.Errorf("reconcile Force cancel requests before ordinary work: %w", err)
	}
	if runtime.GOOS == "linux" && c.cfg.DeviceCertificateFile != "" &&
		(c.lastDeviceCertificateAttempt.IsZero() || time.Since(c.lastDeviceCertificateAttempt) >= 5*time.Minute) {
		_, hadCertificate, inspectErr := inspectProtectedIdentityFile(c.cfg.DeviceCertificateFile, maxEndpointDeviceCertificateBytes)
		if inspectErr != nil {
			fmt.Fprintln(os.Stderr, "Euryphos endpoint certificate:", inspectErr)
		} else {
			c.lastDeviceCertificateAttempt = time.Now()
			if err := c.ensureEndpointDeviceCertificate(ctx); err != nil {
				fmt.Fprintln(os.Stderr, "Euryphos endpoint certificate:", err)
			} else if hadCertificate && c.cfg.AgentAPIURL != "" {
				if err := c.stageEndpointDeviceCertificateRenewal(ctx); err != nil {
					// The Server owns renewal eligibility. A staging outage must
					// not interrupt normal Agent heartbeats or job delivery.
					fmt.Fprintln(os.Stderr, "Euryphos staged endpoint certificate renewal deferred:", err)
				}
				if err := c.reconcileEndpointDeviceCertificateRotation(ctx); err != nil {
					fmt.Fprintln(os.Stderr, "Euryphos endpoint certificate cutover deferred:", err)
				}
			}
		}
	}
	// A persisted job always takes precedence over a new poll. In particular,
	// a job interrupted during execution is reported as uncertain rather than
	// silently executed again after an agent restart.
	if c.cfg.PendingJob != nil {
		return c.resumePendingJob(ctx)
	}

	// Policy definitions are synchronized as opaque data only. Handle
	// cancellation and any persisted Job first; sync failure is non-fatal.
	if err := c.syncPoliciesNATS(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "Euryphos Agent NATS Policy sync:", err)
	}

	inboxSnapshot, err := c.natsInboxSnapshot()
	if err != nil {
		return fmt.Errorf("snapshot encrypted NATS inbox before authoritative claim poll: %w", err)
	}

	pending, err := c.claimNextJobNATS(ctx)
	if err != nil {
		return err
	}
	if pending != nil {
		previousPending := c.cfg.PendingJob
		previousRequestID := c.cfg.NATSClaimRequestID
		c.cfg.PendingJob = pending
		c.cfg.NATSClaimRequestID = ""
		if err := c.persistConfig(); err != nil {
			c.cfg.PendingJob = previousPending
			c.cfg.NATSClaimRequestID = previousRequestID
			return fmt.Errorf("persist NATS-claimed Job before execution: %w", err)
		}
		if err := c.clearNATSInboxSnapshot(inboxSnapshot); err != nil {
			return err
		}
		return c.runClaimedJob(ctx, pending.Payload)
	}
	if err := c.clearNATSInboxSnapshot(inboxSnapshot); err != nil {
		return err
	}

	pendingInventory, err := c.hasPendingInventoryUploadsNATS()
	if err != nil {
		return err
	}
	if pendingInventory {
		if err := c.flushPendingInventoryUploadsNATS(ctx); err != nil {
			return fmt.Errorf("retry pending NATS inventory before collecting a new snapshot: %w", err)
		}
	}
	if c.nextInventoryAt.IsZero() || !time.Now().Before(c.nextInventoryAt) {
		if err := c.uploadInventory(ctx); err != nil {
			return err
		}
		c.scheduleNextInventory()
	}
	return nil
}

// registerActiveJob registers a job as active in the Agent runtime.
func (c *Client) registerActiveJob(pending *PendingJob,cancel context.CancelCauseFunc){
	if c==nil||pending==nil{return}
	c.activeJobMu.Lock()
	c.activeJobID=pending.ID
	c.activeJobClaim=pending.ClaimID
	c.activeJobCancel=cancel
	c.activeJobMu.Unlock()
}

// clearActiveJob removes a completed job from the active job registry.
func (c *Client) clearActiveJob(pending *PendingJob){
	if c==nil||pending==nil{return}
	c.activeJobMu.Lock()
	if c.activeJobID==pending.ID&&c.activeJobClaim==pending.ClaimID{
		c.activeJobID=""
		c.activeJobClaim=""
		c.activeJobCancel=nil
	}
	c.activeJobMu.Unlock()
}

// cancelActiveJobForControl cancels an active job after a valid control request.
func (c *Client) cancelActiveJobForControl(control agentNATSJobForceCancelMessage)bool{
	if c==nil{return false}
	c.activeJobMu.Lock()
	defer c.activeJobMu.Unlock()
	if c.activeJobCancel==nil||c.activeJobID!=control.JobID||c.activeJobClaim!=control.ClaimID{return false}
	c.activeJobCancel(errAgentForceCancelRequested)
	return true
}

// reportForceCancelOutcome reports the Agent outcome of a Force Cancel request.
func (c *Client) reportForceCancelOutcome(ctx context.Context,control agentNATSJobForceCancelMessage,outcome,detail string)error{
	if c==nil||ctx==nil{return errors.New("Agent Force cancel client and context are required")}
	result:=agentNATSJobForceCancelResultMessage{
		ProtocolVersion:agentNATSWorkMessageVersion,Type:agentNATSJobForceCancelResultType,
		MessageID:control.MessageID,RequestID:control.RequestID,JobID:control.JobID,
		ClaimID:control.ClaimID,DeviceID:c.cfg.DeviceID,Outcome:outcome,Detail:detail,ReportedAt:time.Now().UTC(),
	}
	if err:=validateAgentNATSJobForceCancelResult(result);err!=nil{return err}
	var deliveryErr error
	if c.natsRuntime!=nil&&c.natsRuntime.Ready(){
		natsCtx,cancel:=context.WithTimeout(ctx,5*time.Second)
		deliveryErr=c.sendJobForceCancelResultNATS(natsCtx,result)
		cancel()
	}
	if deliveryErr!=nil||c.natsRuntime==nil||!c.natsRuntime.Ready(){
		httpCtx,cancel:=context.WithTimeout(ctx,10*time.Second)
		var ack struct{Status string `json:"status"`}
		path:="/api/v1/devices/"+c.cfg.DeviceID+"/jobs/"+control.JobID+"/force-cancel-result"
		deliveryErr=c.request(httpCtx,"POST",path,result,&ack,c.cfg.DeviceToken)
		cancel()
		if deliveryErr==nil&&ack.Status!="requested"&&ack.Status!="completed"&&ack.Status!="completed_with_errors"&&ack.Status!="already_recorded"{
			deliveryErr=errors.New("HTTPS Force cancel acknowledgement has an unsupported status")
		}
	}
	if deliveryErr!=nil{return fmt.Errorf("report Force cancel outcome %s: %w",control.RequestID,deliveryErr)}
	if c.journal!=nil{
		if err:=c.journal.Delete(agentNATSForceCancelKeyPrefix+control.RequestID);err!=nil{
			return fmt.Errorf("retire acknowledged Force cancel tombstone: %w",err)
		}
	}
	return nil
}

// processForceCancel validates and processes a Force Cancel request.
func (c *Client) processForceCancel(ctx context.Context,control agentNATSJobForceCancelMessage)error{
	if err:=validateAgentNATSJobForceCancelMessage(control);err!=nil{return err}
	if control.DeviceID!=c.cfg.DeviceID{return errors.New("Force cancel request belongs to a different device")}
	if c.journal==nil{return errors.New("Force cancel requires the encrypted Agent journal")}
	if _,err:=c.journal.PutJSONIfAbsent(agentNATSForceCancelKeyPrefix+control.RequestID,control);err!=nil{
		return fmt.Errorf("persist Force cancel tombstone before reconciliation: %w",err)
	}
	pending:=c.cfg.PendingJob
	if pending!=nil&&pending.ID==control.JobID&&pending.ClaimID==control.ClaimID{
		switch pending.Phase{
		case "executing":
			if c.cancelActiveJobForControl(control){
				return nil
			}
			// If the Agent restarted during execution, it cannot prove the
			// process tree stopped. Report an uncertain outcome, never success.
			pending.Status="indeterminate"
			pending.Error="force_cancel_process_state_unknown"
			pending.Result=map[string]any{"message":"The Agent restarted while this action was active and could not verify that its process tree stopped."}
			pending.Phase="reporting"
			if err:=c.persistConfig();err!=nil{return fmt.Errorf("persist uncertain Force cancel outcome: %w",err)}
			if err:=c.reportPendingJob(ctx);err!=nil{return err}
			return c.reportForceCancelOutcome(ctx,control,"failed","The Agent restarted during execution and could not verify process-tree termination.")
		case "starting","received":
			pending.Status="cancelled"
			pending.Error="force_cancelled"
			pending.Result=map[string]any{"message":"The pending instruction was prevented from starting by an administrator Force cancel."}
			pending.Phase="reporting"
			if err:=c.persistConfig();err!=nil{return fmt.Errorf("persist pending instruction cancellation: %w",err)}
			if err:=c.reportPendingJob(ctx);err!=nil{return err}
			return c.reportForceCancelOutcome(ctx,control,"stopped","The instruction was still pending and was prevented from starting.")
		case "reporting":
			previousError:=pending.Error
			if err:=c.reportPendingJob(ctx);err!=nil{return err}
			if previousError=="force_cancelled"{return c.reportForceCancelOutcome(ctx,control,"stopped","The Agent had already confirmed termination and recorded the cancellation result.")}
			return c.reportForceCancelOutcome(ctx,control,"already_completed","The original terminal execution result was preserved and reported before Force cancel reconciliation.")
		default:
			return fmt.Errorf("Force cancel encountered unsupported pending-job phase %q",pending.Phase)
		}
	}
	if control.ClaimID==""{
		return c.reportForceCancelOutcome(ctx,control,"stopped","The instruction was not locally claimed and was prevented from starting.")
	}
	return c.reportForceCancelOutcome(ctx,control,"already_completed","No matching local execution remains; the original claim result was already retired from the Agent journal.")
}

// pendingForceCancelForJob returns the pending Force Cancel state for a job.
func (c *Client) pendingForceCancelForJob(pending *PendingJob)(bool,error){
	if c==nil||c.journal==nil||pending==nil{return false,nil}
	keys,err:=c.journal.KeysWithPrefix(agentNATSForceCancelKeyPrefix);if err!=nil{return false,err}
	for _,key:=range keys{
		var control agentNATSJobForceCancelMessage
		found,err:=c.journal.GetJSON(key,&control);if err!=nil{return false,err};if !found{continue}
		if control.JobID==pending.ID&&(control.ClaimID==""||control.ClaimID==pending.ClaimID){return true,nil}
	}
	return false,nil
}

// completeForceCancelTombstones marks completed Force Cancel records as resolved.
func (c *Client) completeForceCancelTombstones(ctx context.Context,pending *PendingJob,outcome,detail string)error{
	if c==nil||c.journal==nil||pending==nil{return nil}
	keys,err:=c.journal.KeysWithPrefix(agentNATSForceCancelKeyPrefix);if err!=nil{return err}
	for _,key:=range keys{
		var tombstone agentNATSJobForceCancelMessage
		found,err:=c.journal.GetJSON(key,&tombstone);if err!=nil{return err};if !found{continue}
		if tombstone.JobID!=pending.ID||tombstone.ClaimID!=pending.ClaimID{continue}
		if err:=c.reportForceCancelOutcome(ctx,tombstone,outcome,detail);err!=nil{return err}
	}
	return nil
}

// reconcileForceCancellations reconciles stored Force Cancel requests with active jobs.
func (c *Client) reconcileForceCancellations(ctx context.Context)error{
	if c==nil||ctx==nil{return errors.New("Force cancel reconciliation requires Agent and context")}
	var queue struct{Items []agentNATSJobForceCancelMessage `json:"items"`}
	path:="/api/v1/devices/"+c.cfg.DeviceID+"/force-cancellations"
	if err:=c.request(ctx,"GET",path,nil,&queue,c.cfg.DeviceToken);err!=nil{return err}
	for _,control:=range queue.Items{
		if err:=c.processForceCancel(ctx,control);err!=nil{return fmt.Errorf("reconcile Force cancel %s: %w",control.RequestID,err)}
	}
	return nil
}

// scheduleNextInventory calculates the next scheduled inventory time.
func (c *Client) scheduleNextInventory() {
	interval := time.Duration(c.cfg.InventoryIntervalSeconds) * time.Second
	stagger := time.Duration(c.cfg.RandomStaggerSeconds) * time.Second
	delay, err := randomizedInventoryDelay(interval, stagger)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Euryphos agent: inventory schedule jitter unavailable:", err)
		delay = interval
	}
	c.nextInventoryAt = time.Now().Add(delay)
}

// uploadInventory queues one bounded, encrypted snapshot per category and
// waits for a correlated Server acknowledgement before retiring each entry.
func (c *Client) uploadInventory(ctx context.Context) error {
	if c == nil || ctx == nil {
		return errors.New("Agent inventory client and context are required")
	}
	system := systemInfo()
	items := []struct {
		name string
		data any
	}{
		{"system", system},
		{"network", networkInventory()},
		{"storage", collectStorageInventory()},
		{"services", collectServicesInventory()},
		{"software", softwareInventory()},
	}
	observedAt := time.Now().UTC()
	pending := make([]PendingInventoryUpload, 0, len(items))
	for _, item := range items {
		snapshot, err := newPendingInventoryUpload(c.cfg.DeviceID, item.name, item.data, observedAt)
		if err != nil {
			return err
		}
		// Validate the compressed broker frame before writing any part of the
		// snapshot set to the journal. Oversized input must fail boundedly.
		if _, err := encodeAgentNATSInventoryUpload(snapshot); err != nil {
			return err
		}
		pending = append(pending, snapshot)
	}
	if c.journal == nil {
		if c.inventoryNATSOverride == nil {
			return errors.New("encrypted Agent journal is required for durable NATS inventory upload")
		}
		for _, snapshot := range pending {
			if err := c.sendInventoryUploadNATS(ctx, snapshot); err != nil {
				return err
			}
		}
		return nil
	}
	if err := c.flushPendingInventoryUploadsNATS(ctx); err != nil {
		return fmt.Errorf("flush older inventory snapshots before replacing them: %w", err)
	}
	for _, snapshot := range pending {
		if err := c.queueInventoryUploadNATS(snapshot); err != nil {
			return err
		}
	}
	return c.flushPendingInventoryUploadsNATS(ctx)
}
// execute dispatches a validated job to its execution handler.
func (c *Client) execute(ctx context.Context, id, claimID, action string, payload map[string]any) error {
	if err := validateJobIdentity(id, claimID); err != nil {
		return fmt.Errorf("refuse to execute job with invalid identity: %w", err)
	}
	state, result, failureCode := executeAction(ctx, action, payload)
	return c.submitJobResult(ctx, id, claimID, state, result, failureCode)
}

// executeAction executes a supported action payload.
func executeAction(ctx context.Context, action string, payload map[string]any) (string, map[string]any, string) {
	return executeActionWithPatchExecutor(ctx, action, payload, patchAction)
}

// executeActionWithPatchExecutor executes a patch action using the configured patch executor.
func executeActionWithPatchExecutor(ctx context.Context, action string, payload map[string]any, runPatch func(context.Context, string) (map[string]any, error)) (string, map[string]any, string) {
	result := map[string]any{"message": "Action is recognized by the agent protocol but no platform executor is enabled for this action."}
	state := "failed"
	failureCode := "executor_not_implemented"
	switch action {
	case "inventory.refresh":
		result = map[string]any{"message": "Inventory refreshed"}
		state = "succeeded"
	case "service.control":
		controlResult, err := controlService(ctx, payload)
		if err != nil {
			result = map[string]any{"message": err.Error()}
			failureCode = "service_control_failed"
		} else {
			result = controlResult
			state = "succeeded"
		}
	case "patch.scan", "patch.install":
		patchResult, err := runPatch(ctx, action)
		if err != nil {
			result = map[string]any{"message": err.Error()}
			failureCode = "patch_action_failed"
		} else {
			result = patchResult
			state = "succeeded"
			failureCode = ""
		}
	case "configuration.apply", "device.reboot", "device.shutdown", "agent.update":
		result["error"] = "executor_not_implemented"
	default:
		result = map[string]any{"message": "This action is not supported by the Euryphos Agent.", "error": "unsupported_action"}
		failureCode = "unsupported_action"
	}
	return state, result, failureCode
}

// runClaimedJob runs a claimed job and records its outcome.
func (c *Client) runClaimedJob(ctx context.Context, payload map[string]any) error {
	pending := c.cfg.PendingJob
	if pending == nil || (pending.Phase != "received" && pending.Phase != "accepted") {
		return errors.New("no newly received or accepted job is available for execution")
	}
	if payload != nil {
		pending.Payload = payload
	}
	if pending.Payload == nil {
		pending.Payload = map[string]any{}
	}
	if pending.Phase == "received" {
		if err := c.acknowledgeDurableJobAcceptance(ctx, pending); err != nil {
			expired, discardErr := c.discardPendingJobAfterServerExpiry(pending, err)
			if discardErr != nil {
				return fmt.Errorf("discard Server-expired unaccepted claim: %w", discardErr)
			}
			if expired {
				return nil
			}
			if c.isClaimConflict(err) {
				retired, reconcileErr := c.retirePendingJobAfterServerResolution(ctx, pending)
				if reconcileErr == nil && retired {
					return nil
				}
				if reconcileErr != nil {
					return fmt.Errorf("acknowledge durable job acceptance: %w (claim reconciliation: %v)", err, reconcileErr)
				}
			}
			return fmt.Errorf("acknowledge durable job acceptance: %w", err)
		}
	}
	pending.Phase = "starting"
	if err := c.persistConfig(); err != nil {
		pending.Phase = "received"
		return fmt.Errorf("persist job start phase before acknowledgement: %w", err)
	}
	// Tell the server this claim is now owned by an executing agent before
	// starting work. The server handles a repeated acknowledgement idempotently.
	if err := c.acknowledgeJobStart(ctx, pending); err != nil {
		if c.isClaimConflict(err) {
			retired, reconcileErr := c.retirePendingJobAfterServerResolution(ctx, pending)
			if reconcileErr == nil && retired {
				return nil
			}
			if reconcileErr != nil {
				return fmt.Errorf("acknowledge job start: %w (claim reconciliation: %v)", err, reconcileErr)
			}
		}
		return fmt.Errorf("acknowledge job start: %w", err)
	}
	pending.Phase = "executing"
	if err := c.persistConfig(); err != nil {
		return fmt.Errorf("persist job execution phase before action: %w", err)
	}

	executionCtx, cancelExecution := context.WithCancelCause(ctx)
	c.registerActiveJob(pending,cancelExecution)
	cancelPending,checkErr:=c.pendingForceCancelForJob(pending)
	if checkErr!=nil{
		c.clearActiveJob(pending);cancelExecution(context.Canceled)
		return fmt.Errorf("check durable Force cancel before starting action: %w",checkErr)
	}
	if cancelPending{cancelExecution(errAgentForceCancelRequested)}
	stopHeartbeat := c.startJobHeartbeat(executionCtx, pending, 30*time.Second)
	_ = c.reportJobProgress(ctx, pending, "preparing", "The Agent accepted the job and is preparing execution.")
	var state, failureCode string
	var result map[string]any
	if errors.Is(context.Cause(executionCtx),errAgentForceCancelRequested) {
		state="cancelled"
		failureCode="force_cancelled"
		result=map[string]any{"message":"The pending instruction was prevented from starting by an administrator Force cancel."}
	} else {
		_ = c.reportJobProgress(ctx, pending, "executing", "The requested action is executing.")
		if pending.Action == "inventory.refresh" {
		if err := c.uploadInventory(executionCtx); err != nil {
			state = "failed"
			failureCode = "inventory_refresh_failed"
			result = map[string]any{"message": err.Error()}
		} else {
			c.scheduleNextInventory()
			state = "succeeded"
			result = map[string]any{"message": "Inventory refreshed"}
		}
		} else {
			state, result, failureCode = executeAction(executionCtx, pending.Action, payload)
		}
	}
	c.clearActiveJob(pending)
	forceCancelCause := errors.Is(context.Cause(executionCtx),errAgentForceCancelRequested)
	if forceCancelCause {
		if resultFlag,_:=result["force_cancel_terminated"].(bool);resultFlag || pending.Action=="inventory.refresh" {
			state="cancelled"
			failureCode="force_cancelled"
			result=map[string]any{"message":"The Agent confirmed the active instruction stopped after administrator Force cancel."}
		} else if state=="succeeded" {
			// The action completed before the cancellation took effect. Preserve
			// the original result and report already-completed, not stopped.
		} else {
			failureCode="force_cancel_process_stop_failed"
			result=map[string]any{"message":"The Agent could not confirm termination of the managed process tree after Force cancel."}
		}
	}
	if ctx.Err() != nil && !forceCancelCause {
		state = "indeterminate"
		failureCode = "agent_interrupted_outcome_unknown"
		result = map[string]any{
			"message": "The job execution deadline expired before a confirmed result. The action may have taken effect; its outcome is indeterminate and it was not automatically repeated.",
		}
	}
	stopHeartbeat()
	cancelExecution(context.Canceled)
	pending.Status = state
	pending.Result = result
	pending.Error = failureCode
	pending.Phase = "reporting"
	c.jobStateMu.Lock()
	persistErr := c.persistConfig()
	c.jobStateMu.Unlock()
	if persistErr != nil {
		return fmt.Errorf("persist job result before reporting: %w", persistErr)
	}
	_ = c.reportJobProgress(ctx, pending, "reporting", "Execution returned an outcome; preparing the result report.")
	if err:=c.reportPendingJob(ctx);err!=nil{return err}
	forceOutcome:="already_completed"
	forceDetail:="The original action completed and its terminal result was preserved."
	if pending.Error=="force_cancelled"{
		forceOutcome="stopped"
		forceDetail="The Agent confirmed the managed execution was terminated after Force cancel."
	}else if pending.Error=="force_cancel_process_stop_failed"{
		forceOutcome="failed"
		forceDetail="The Agent could not confirm that the managed process tree stopped."
	}
	return c.completeForceCancelTombstones(ctx,pending,forceOutcome,forceDetail)
}

// reportJobProgress stores and sends a job progress update.
func (c *Client) reportJobProgress(ctx context.Context, pending *PendingJob, stage, message string) error {
	if c == nil || pending == nil {
		return errors.New("pending job is required for progress reporting")
	}
	if !validAgentNATSJobProgressStage(stage) || message == "" || strings.TrimSpace(message) != message ||
		len(message) > agentNATSJobProgressMaxMessage || strings.ContainsAny(message, "\r\n") {
		return errors.New("job progress stage or message is invalid")
	}
	c.jobStateMu.Lock()
	if c.cfg.PendingJob != pending || (pending.Phase != "executing" && pending.Phase != "reporting") {
		c.jobStateMu.Unlock()
		return errors.New("job progress does not match the active pending claim")
	}
	if pending.ProgressSequence >= agentNATSJobProgressMaxSequence {
		c.jobStateMu.Unlock()
		return errors.New("Agent job progress sequence is exhausted")
	}
	messageID, err := newAgentNATSMessageID()
	if err != nil {
		c.jobStateMu.Unlock()
		return err
	}
	pending.ProgressSequence++
	pending.PendingProgress = append(pending.PendingProgress, PendingJobProgress{
		MessageID: messageID, Sequence: pending.ProgressSequence, Stage: stage, Message: message,
	})
	if err := c.persistConfig(); err != nil {
		pending.PendingProgress = pending.PendingProgress[:len(pending.PendingProgress)-1]
		pending.ProgressSequence--
		c.jobStateMu.Unlock()
		return fmt.Errorf("persist pending job progress before delivery: %w", err)
	}
	c.jobStateMu.Unlock()
	return c.flushPendingJobProgress(ctx, pending)
}

// flushPendingJobProgress sends progress updates retained for retry.
func (c *Client) flushPendingJobProgress(ctx context.Context, pending *PendingJob) error {
	if c == nil || pending == nil || ctx == nil {
		return errors.New("pending job and context are required to flush progress")
	}
	for {
		c.jobStateMu.Lock()
		if c.cfg.PendingJob != pending || c.cfg.PendingJob.ID != pending.ID ||
			c.cfg.PendingJob.ClaimID != pending.ClaimID {
			c.jobStateMu.Unlock()
			return errors.New("pending job changed while progress was being delivered")
		}
		if len(pending.PendingProgress) == 0 {
			c.jobStateMu.Unlock()
			return nil
		}
		event := pending.PendingProgress[0]
		c.jobStateMu.Unlock()

		var deliveryErr error
		if c.natsRuntime != nil && c.natsRuntime.Ready() {
			natsCtx, cancel := context.WithTimeout(ctx, agentNATSJobProgressTimeout)
			deliveryErr = c.sendPendingJobProgressNATS(natsCtx, pending, event)
			cancel()
		}
		if deliveryErr != nil || c.natsRuntime == nil || !c.natsRuntime.Ready() {
			httpCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			deliveryErr = c.sendPendingJobProgressHTTP(httpCtx, pending, event)
			cancel()
		}
		if deliveryErr != nil {
			return fmt.Errorf("deliver pending job progress sequence %d: %w", event.Sequence, deliveryErr)
		}

		c.jobStateMu.Lock()
		if c.cfg.PendingJob != pending || len(pending.PendingProgress) == 0 ||
			pending.PendingProgress[0].MessageID != event.MessageID ||
			pending.PendingProgress[0].Sequence != event.Sequence {
			c.jobStateMu.Unlock()
			return errors.New("pending job progress queue changed during delivery")
		}
		pending.PendingProgress = append([]PendingJobProgress(nil), pending.PendingProgress[1:]...)
		persistErr := c.persistConfig()
		c.jobStateMu.Unlock()
		if persistErr != nil {
			return fmt.Errorf("retire acknowledged job progress from encrypted journal: %w", persistErr)
		}
	}
}

// sendPendingJobProgressHTTP sends a pending progress update through the Server API.
func (c *Client) sendPendingJobProgressHTTP(ctx context.Context, pending *PendingJob, event PendingJobProgress) error {
	message, err := newAgentNATSJobProgressMessage(pending, event, c.cfg.DeviceID)
	if err != nil {
		return err
	}
	var ack struct {
		Status   string `json:"status"`
		Sequence uint64 `json:"sequence"`
	}
	path := "/api/v1/devices/" + c.cfg.DeviceID + "/jobs/" + pending.ID + "/progress"
	if err := c.request(ctx, "POST", path, message, &ack, c.cfg.DeviceToken); err != nil {
		return err
	}
	if ack.Sequence != event.Sequence || (ack.Status != "progress_recorded" && ack.Status != "duplicate_ignored") {
		return errors.New("HTTPS job progress acknowledgement does not match the pending event")
	}
	return nil
}

// startJobHeartbeat starts periodic heartbeats for an active job.
func (c *Client) startJobHeartbeat(parent context.Context, pending *PendingJob, interval time.Duration) func() {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	heartbeatCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatCtx.Done():
				return
			case <-ticker.C:
				deviceCtx, deviceCancel := context.WithTimeout(heartbeatCtx, 10*time.Second)
				if err := c.sendDeviceHeartbeat(deviceCtx); err != nil && heartbeatCtx.Err() == nil {
					fmt.Fprintln(os.Stderr, "Euryphos Agent NATS device heartbeat:", err)
				}
				deviceCancel()
				cancelPollCtx,cancelPollCancel:=context.WithTimeout(heartbeatCtx,5*time.Second)
				if err:=c.reconcileForceCancellations(cancelPollCtx);err!=nil&&heartbeatCtx.Err()==nil{
					fmt.Fprintln(os.Stderr,"Euryphos Agent Force cancel check:",err)
				}
				cancelPollCancel()

				jobCtx, jobCancel := context.WithTimeout(heartbeatCtx, 10*time.Second)
				var heartbeatErr error
				c.jobStateMu.Lock()
				var heartbeatSequence uint64
				if pending.HeartbeatSequence >= agentNATSJobHeartbeatMaxSequence {
					heartbeatErr = errors.New("Agent NATS job heartbeat sequence is exhausted")
				} else {
					pending.HeartbeatSequence++
					heartbeatSequence = pending.HeartbeatSequence
					// Commit the sequence to the encrypted journal before sending. If
					// the broker commits but its reply is lost, a retry must use a
					// higher sequence rather than replaying a lease refresh.
					heartbeatErr = c.persistConfig()
				}
				c.jobStateMu.Unlock()
				if heartbeatErr == nil {
					heartbeatErr = c.sendJobHeartbeatNATS(jobCtx, pending, heartbeatSequence)
				}
				if heartbeatErr != nil {
					// HTTPS remains the recovery path when NATS is disabled,
					// disconnected, or does not return a valid correlated ACK.
					_ = c.submitJobResult(jobCtx, pending.ID, pending.ClaimID, "started",
						map[string]any{"message": "Execution heartbeat"}, "")
				}
				jobCancel()
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// resumePendingJob resumes recovery for a job already stored in the local journal.
func (c *Client) resumePendingJob(ctx context.Context) error {
	pending := c.cfg.PendingJob
	if pending == nil {
		return nil
	}
	if err := validateJobIdentity(pending.ID, pending.ClaimID); err != nil {
		return fmt.Errorf("refuse to resume pending job with invalid identity: %w", err)
	}
	if pending.Phase == "received" && pending.Payload != nil {
		// Retry the same durable acceptance record before asking the Server
		// whether the claim was reclaimed. The stable acceptance ID makes a
		// lost response safe to retry without changing the receipt timestamp.
		return c.runClaimedJob(ctx, pending.Payload)
	}
	if pending.Phase == "accepted" {
		if pending.Payload == nil {
			return errors.New("accepted job journal has no persisted payload; refusing to execute an incomplete record")
		}
		return c.runClaimedJob(ctx, pending.Payload)
	}
	if pending.Phase == "received" {
		// Legacy journals did not persist the job payload or an acceptance ID.
		// They cannot safely resume execution, so retain the previous retirement
		// reconciliation behavior rather than inventing an empty payload.
		retired, err := c.retirePendingJobAfterServerResolution(ctx, pending)
		if err != nil {
			return fmt.Errorf("reconcile legacy unstarted job claim: %w", err)
		}
		if retired {
			return nil
		}
	}
	if pending.Phase == "reporting" {
		return c.reportPendingJob(ctx)
	}
	if pending.Phase == "starting" {
		// The start request may have reached the server even if its response
		// was lost. Repeating it is safe; the server acknowledges the same
		// claim idempotently. We still do not run the action after restart.
		if err := c.acknowledgeJobStart(ctx, pending); err != nil {
			if c.isClaimConflict(err) {
				retired, reconcileErr := c.retirePendingJobAfterServerResolution(ctx, pending)
				if reconcileErr == nil && retired {
					return nil
				}
				if reconcileErr != nil {
					return fmt.Errorf("%w (claim reconciliation: %v)", err, reconcileErr)
				}
			}
			return err
		}
	}
	if pending.Phase != "received" && pending.Phase != "starting" && pending.Phase != "executing" {
		return fmt.Errorf("unknown persisted job phase %q", pending.Phase)
	}
	// The executing phase is persisted before invoking the action. If recovery
	// finds that phase, the action may have taken effect without a durable result.
	// Earlier phases are known not to have entered execution and remain failures.
	if pending.Phase == "executing" {
		pending.Status = "indeterminate"
		pending.Error = "agent_interrupted_outcome_unknown"
		pending.Result = map[string]any{
			"message": "The Agent restarted while this action was executing. It may have taken effect, but no terminal result was durably recorded; it was not automatically repeated because its outcome is indeterminate.",
		}
	} else {
		pending.Status = "failed"
		pending.Error = "agent_interrupted_before_execution"
		pending.Result = map[string]any{
			"message": "The Agent restarted before this action entered execution. The action was not run and was not automatically replayed.",
		}
	}
	pending.Phase = "reporting"
	if err := c.persistConfig(); err != nil {
		return fmt.Errorf("persist interrupted job outcome: %w", err)
	}
	return c.reportPendingJob(ctx)
}

// reportPendingJob reports the outcome of a job retained in the local journal.
func (c *Client) reportPendingJob(ctx context.Context) error {
	pending := c.cfg.PendingJob
	if pending == nil {
		return nil
	}
	if pending.Phase != "reporting" {
		return fmt.Errorf("job %q is not ready to report", pending.ID)
	}
	// Progress events are durably queued before transport. Do not retire the
	// terminal result while any earlier progress event is still unacknowledged.
	if err := c.flushPendingJobProgress(ctx, pending); err != nil {
		if c.isClaimConflict(err) {
			retired, reconcileErr := c.retirePendingJobAfterServerResolution(ctx, pending)
			if reconcileErr == nil && retired {
				return nil
			}
			if reconcileErr != nil {
				return fmt.Errorf("%w (claim reconciliation: %v)", err, reconcileErr)
			}
		}
		return err
	}
	// Persist one stable NATS result message ID before attempting the broker.
	// If the Server commits but the reply is lost, retrying this same ID is
	// safe: the SQL claim/result handler is idempotent for the same terminal claim.
	if pending.NATSResultMessageID == "" {
		messageID, err := newAgentNATSMessageID()
		if err != nil {
			return err
		}
		pending.NATSResultMessageID = messageID
		if err := c.persistConfig(); err != nil {
			pending.NATSResultMessageID = ""
			return fmt.Errorf("persist stable NATS result message ID: %w", err)
		}
	}

	var resultErr error
	if c.natsRuntime != nil && c.natsRuntime.Ready() {
		natsCtx, cancel := context.WithTimeout(ctx, agentNATSJobResultTimeout)
		resultErr = c.sendPendingJobResultNATS(natsCtx, pending)
		cancel()
	}
	if resultErr != nil || c.natsRuntime == nil || !c.natsRuntime.Ready() {
		// HTTPS remains the recovery path for a disconnected broker, malformed
		// reply, stale claim or lost request/reply after a possible SQL commit.
		resultErr = c.submitJobResult(ctx, pending.ID, pending.ClaimID, pending.Status, pending.Result, pending.Error)
	}
	if resultErr != nil {
		if c.isClaimConflict(resultErr) {
			retired, reconcileErr := c.retirePendingJobAfterServerResolution(ctx, pending)
			if reconcileErr == nil && retired {
				return nil
			}
			if reconcileErr != nil {
				return fmt.Errorf("%w (claim reconciliation: %v)", resultErr, reconcileErr)
			}
		}
		return resultErr
	}
	c.cfg.PendingJob = nil
	if err := c.persistConfig(); err != nil {
		c.cfg.PendingJob = pending
		return fmt.Errorf("clear completed job journal: %w", err)
	}
	return nil
}

// submitJobResult submits a completed job result to the Server.
func (c *Client) submitJobResult(ctx context.Context, id, claimID, state string, result map[string]any, failureCode string) error {
	if err := validateJobIdentity(id, claimID); err != nil {
		return fmt.Errorf("refuse to submit result for invalid job identity: %w", err)
	}
	body := map[string]any{"claim_id": claimID, "status": state, "result": result}
	if (state == "failed" || state == "cancelled" || state == "indeterminate") && failureCode != "" {
		body["error"] = failureCode
	}
	return c.request(ctx, "POST", "/api/v1/devices/"+c.cfg.DeviceID+"/jobs/"+id+"/result", body, nil, c.cfg.DeviceToken)
}


// isClaimConflict reports whether an API error represents a stale job claim.
func (c *Client) isClaimConflict(err error) bool {
	var statusErr *HTTPStatusError
	return errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusConflict
}

// retirePendingJobAfterServerResolution retires a pending job after the Server confirms its final state.
func (c *Client) retirePendingJobAfterServerResolution(ctx context.Context, pending *PendingJob) (bool, error) {
	if pending == nil || c.cfg.PendingJob == nil ||
		c.cfg.PendingJob.ID != pending.ID || c.cfg.PendingJob.ClaimID != pending.ClaimID {
		return false, errors.New("persisted job journal changed during claim reconciliation")
	}
	if err := validateJobIdentity(pending.ID, pending.ClaimID); err != nil {
		return false, fmt.Errorf("refuse claim reconciliation for invalid identity: %w", err)
	}
	var resolution struct {
		JournalAction string `json:"journal_action"`
	}
	path := "/api/v1/devices/" + c.cfg.DeviceID + "/jobs/" + pending.ID + "/claims/" + pending.ClaimID
	if err := c.request(ctx, http.MethodGet, path, nil, &resolution, c.cfg.DeviceToken); err != nil {
		return false, err
	}
	authorized := resolution.JournalAction == "retire"
	if resolution.JournalAction == "retire_if_not_started" &&
		(pending.Phase == "received" || pending.Phase == "starting") {
		authorized = true
	}
	if !authorized {
		return false, nil
	}
	if err := c.persistClaimTombstone(pending, resolution.JournalAction); err != nil {
		return false, fmt.Errorf("persist server-authorized claim tombstone: %w", err)
	}
	c.cfg.PendingJob = nil
	if err := c.persistConfig(); err != nil {
		c.cfg.PendingJob = pending
		return false, fmt.Errorf("persist server-authorized journal retirement: %w", err)
	}
	return true, nil
}

// claimTombstoneKey builds the stable local key for a claim tombstone.
func claimTombstoneKey(jobID, claimID string) string {
	return "claim_tombstone:" + jobID + ":" + claimID
}

// persistClaimTombstone stores a claim tombstone in the local journal.
func (c *Client) persistClaimTombstone(pending *PendingJob, journalAction string) error {
	if pending == nil {
		return errors.New("cannot persist a tombstone for an invalid job claim")
	}
	if err := validateJobIdentity(pending.ID, pending.ClaimID); err != nil {
		return fmt.Errorf("cannot persist a tombstone for an invalid job claim: %w", err)
	}
	if c.journal == nil {
		return nil // Legacy unit tests without a durable journal.
	}
	if journalAction != "retire" && journalAction != "retire_if_not_started" {
		return errors.New("cannot persist a tombstone without an explicit server retirement action")
	}
	tombstone := ClaimTombstone{
		JobID: pending.ID, ClaimID: pending.ClaimID, Phase: pending.Phase,
		JournalAction: journalAction, CreatedAt: time.Now().UTC(),
	}
	return c.journal.PutJSON(claimTombstoneKey(pending.ID, pending.ClaimID), tombstone)
}

// reconcileCancellationTombstones reconciles cancellation tombstones after recovery.
func (c *Client) reconcileCancellationTombstones(ctx context.Context) error {
	if c.journal == nil {
		return nil
	}
	keys, err := c.journal.KeysWithPrefix("claim_tombstone:")
	if err != nil { return err }
	for _, key := range keys {
		var tombstone ClaimTombstone
		found, err := c.journal.GetJSON(key, &tombstone)
		if err != nil { return err }
		if !found { continue }
		if key != claimTombstoneKey(tombstone.JobID, tombstone.ClaimID) {
			return errors.New("encrypted claim tombstone has an invalid identity binding")
		}
		if err := validateJobIdentity(tombstone.JobID, tombstone.ClaimID); err != nil {
			return fmt.Errorf("encrypted claim tombstone has an invalid identity binding: %w", err)
		}
		var resolution struct {
			JobID         string `json:"job_id"`
			DeviceID      string `json:"device_id"`
			ClaimID       string `json:"claim_id"`
			JournalAction string `json:"journal_action"`
		}
		path := "/api/v1/devices/" + c.cfg.DeviceID + "/jobs/" + tombstone.JobID + "/claims/" + tombstone.ClaimID
		if err := c.request(ctx, http.MethodGet, path, nil, &resolution, c.cfg.DeviceToken); err != nil {
			return fmt.Errorf("server claim resolution for tombstone %q: %w", tombstone.JobID, err)
		}
		if resolution.JobID != tombstone.JobID || resolution.DeviceID != c.cfg.DeviceID || resolution.ClaimID != tombstone.ClaimID {
			return fmt.Errorf("server claim resolution identity mismatch for tombstone %q", tombstone.JobID)
		}
		authorized := resolution.JournalAction == "retire"
		if resolution.JournalAction == "retire_if_not_started" &&
			(tombstone.Phase == "received" || tombstone.Phase == "starting") {
			authorized = true
		}
		if !authorized {
			return fmt.Errorf("server has not confirmed retirement of claim %q; ordinary queued work is blocked", tombstone.ClaimID)
		}
		if err := c.journal.Delete(key); err != nil {
			return fmt.Errorf("retire reconciled claim tombstone %q: %w", tombstone.JobID, err)
		}
	}
	return nil
}

// persistAgentConfig stores the Agent configuration in its local state.
func (c *Client) persistAgentConfig() error {
	if c.configPath == "" {
		return nil
	}
	config := c.cfg
	config.PendingJob = nil
	return saveConfig(c.configPath, config)
}

// persistConfig writes the Agent configuration file.
func (c *Client) persistConfig() error {
	if c.journal == nil {
		if c.configPath == "" {
			// Unit tests may construct a Client without a configuration path.
			return nil
		}
		return saveConfig(c.configPath, c.cfg)
	}
	if c.cfg.PendingJob != nil {
		if err := c.journal.PutJSON("pending_job", c.cfg.PendingJob); err != nil {
			return fmt.Errorf("persist pending job in encrypted SQLite: %w", err)
		}
		return nil
	}
	if err := c.persistAgentConfig(); err != nil {
		return fmt.Errorf("persist Agent configuration without journal data: %w", err)
	}
	if err := c.journal.Delete("pending_job"); err != nil {
		return fmt.Errorf("retire pending job from encrypted SQLite: %w", err)
	}
	return nil
}

// validateServiceControl validates a requested operating-system service operation.
func validateServiceControl(serviceName, operation string) error {
	if len(serviceName) < 1 || len(serviceName) > 256 {
		return errors.New("service_name must contain 1 to 256 characters")
	}
	// Do not accept the command's own executable name as a target service.
	// Service names are still passed as a single argument, never through a shell.
	if strings.EqualFold(serviceName, "systemctl") {
		return errors.New("service_name is a reserved command name")
	}
	first := serviceName[0]
	if !(first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z' || first >= '0' && first <= '9') {
		return errors.New("service_name must begin with a letter or number")
	}
	for _, char := range serviceName {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9' || strings.ContainsRune("._@:-", char)) {
			return errors.New("service_name contains unsupported characters")
		}
	}
	switch operation {
	case "start", "stop", "restart", "enable", "disable":
		return nil
	default:
		return errors.New("unsupported service operation")
	}
}

// controlService executes a supported operating-system service operation.
func controlService(ctx context.Context, payload map[string]any) (map[string]any, error) {
	serviceName:=strings.TrimSpace(fmt.Sprint(payload["service_name"]))
	operation:=strings.ToLower(strings.TrimSpace(fmt.Sprint(payload["operation"])))
	if err:=validateServiceControl(serviceName,operation);err!=nil{return nil,err}
	commandContext,cancel:=context.WithTimeout(ctx,35*time.Second)
	defer cancel()
	commandName:=""
	var args []string
	switch runtime.GOOS{
	case "linux":
		if _,err:=exec.LookPath("systemctl");err!=nil{return nil,errors.New("systemctl is unavailable on this endpoint")}
		commandName="systemctl";args=[]string{operation,serviceName}
	case "windows":
		scriptName:=strings.ReplaceAll(serviceName,"'","''")
		script:="$ErrorActionPreference='Stop'; $serviceName='"+scriptName+"'; "
		switch operation{
		case "start":script+="Start-Service -Name $serviceName -ErrorAction Stop"
		case "stop":script+="Stop-Service -Name $serviceName -ErrorAction Stop"
		case "restart":script+="Restart-Service -Name $serviceName -ErrorAction Stop"
		case "enable":script+="Set-Service -Name $serviceName -StartupType Automatic -ErrorAction Stop"
		case "disable":script+="Set-Service -Name $serviceName -StartupType Disabled -ErrorAction Stop"
		}
		commandName="powershell.exe";args=[]string{"-NoProfile","-NonInteractive","-Command",script}
	default:return nil,errors.New("service control is unsupported on this platform")
	}
	output,forceCancelled,err:=runManagedProcess(commandContext,commandName,args...)
	if forceCancelled{return map[string]any{"service_name":serviceName,"operation":operation,"platform":runtime.GOOS,"force_cancel_terminated":true,"message":"The managed process tree was terminated."},nil}
	if err!=nil{
		detail:=strings.TrimSpace(output);if len(detail)>512{detail=detail[:512]}
		if detail!=""{return nil,fmt.Errorf("service %s %s failed: %s",serviceName,operation,detail)}
		return nil,fmt.Errorf("service %s %s failed: %w",serviceName,operation,err)
	}
	return map[string]any{"service_name":serviceName,"operation":operation,"platform":runtime.GOOS,"status":"succeeded"},nil
}

// request sends an authenticated request to the Server API.
func (c *Client) request(ctx context.Context, method, path string, body, out any, bearer string) error {
	requestBase := c.cfg.ServerURL
	requestClient := c.http
	useDeviceMTLS := c.cfg.AgentAPIURL != "" && strings.HasPrefix(path, "/api/v1/devices/") && !strings.HasSuffix(path, "/identity/certificate")
	if useDeviceMTLS {
		if c.serverCRLRefreshOverride != nil {
			if err := c.serverCRLRefreshOverride(ctx); err != nil {
				return fmt.Errorf("refresh Server CRL test override: %w", err)
			}
		} else if err := c.refreshServerCertificateRevocationList(ctx); err != nil {
			return fmt.Errorf("refresh and verify Server certificate revocation list: %w", err)
		}
		if c.agentHTTP == nil {
			var client *http.Client
			var err error
			if c.serverCRLRefreshOverride != nil {
				client, err = newDeviceMTLSHTTPClient(c.cfg)
			} else {
				crlPath, pathErr := endpointDeviceServerCRLPath(c.configPath)
				if pathErr != nil {
					return pathErr
				}
				client, err = newDeviceMTLSHTTPClientWithCRL(c.cfg, crlPath)
			}
			if err != nil {
				return fmt.Errorf("initialize required device mTLS transport: %w", err)
			}
			c.agentHTTP = client
		}
		requestBase = c.cfg.AgentAPIURL
		requestClient = c.agentHTTP
		bearer = ""
	}
	if requestClient == nil {
		return errors.New("HTTP transport is not initialized")
	}
	var data []byte
	var err error
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, requestBase+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := requestClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var failure struct {
			Code string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 8<<10)).Decode(&failure)
		return &HTTPStatusError{StatusCode: res.StatusCode, Path: path, Code: failure.Code}
	}
	if out != nil {
		return json.NewDecoder(res.Body).Decode(out)
	}
	return nil
}
// heartbeatInfo collects the device facts required for a heartbeat.
func heartbeatInfo() map[string]any {
	host, _ := os.Hostname()
	return map[string]any{"hostname": host, "os_family": runtime.GOOS, "os_version": operatingSystemVersion()}
}

// heartbeatData builds the Agent heartbeat payload.
func (c *Client) heartbeatData() map[string]any {
	if c.heartbeatPayload == nil {
		c.heartbeatPayload = heartbeatInfo()
	}
	return c.heartbeatPayload
}

// sendDeviceHeartbeat submits device presence through the certificate-authenticated
// NATS request/reply session. Production never falls back to device-management HTTPS.
func (c *Client) sendDeviceHeartbeat(ctx context.Context) error {
	if c == nil || ctx == nil {
		return errors.New("Agent device heartbeat client and context are required")
	}
	data := c.heartbeatData()
	if c.deviceHeartbeatNATSOverride != nil {
		return c.deviceHeartbeatNATSOverride(ctx, data)
	}
	return c.sendDeviceHeartbeatNATS(ctx, data)
}

// operatingSystemVersion returns the operating-system version and build.
func operatingSystemVersion() string {
	if runtime.GOOS == "linux" {
		if b, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "PRETTY_NAME=") {
					value := strings.TrimSpace(strings.TrimPrefix(line, "PRETTY_NAME="))
					return strings.Trim(value, string(rune(34)))
				}
			}
		}
	}
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_OperatingSystem).Caption + ' ' + (Get-CimInstance Win32_OperatingSystem).Version").Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	return runtime.GOARCH
}

// systemInfo collects the current device system inventory.
func systemInfo() map[string]any {
	host, _ := os.Hostname()
	out := map[string]any{
		"schema_version": 1,
		"hostname": host,
		"os_family": runtime.GOOS,
		"os_version": operatingSystemVersion(),
		"architecture": runtime.GOARCH,
		"agent_version": agentVersion,
		"timezone": time.Local.String(),
	}
	for key, value := range collectPlatformFacts() {
		out[key] = value
	}
	return out
}
// softwareInventory collects the installed-software inventory.
func softwareInventory() []map[string]any {
	var out []map[string]any
	if runtime.GOOS == "linux" {
		if b, e := exec.Command("dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n").Output(); e == nil {
			for _, line := range strings.Split(string(b), "\n") {
				p := strings.SplitN(line, "\t", 2)
				if len(p) == 2 && p[0] != "" {
					out = append(out, map[string]any{"name": p[0], "version": p[1], "package_manager": "dpkg"})
				}
			}
		} else if b, e := exec.Command("rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n").Output(); e == nil {
			for _, line := range strings.Split(string(b), "\n") {
				p := strings.SplitN(line, "\t", 2)
				if len(p) == 2 && p[0] != "" {
					out = append(out, map[string]any{"name": p[0], "version": p[1], "package_manager": "rpm"})
				}
			}
		} else if b, e := exec.Command("pacman", "-Q").Output(); e == nil {
			for _, line := range strings.Split(string(b), "\n") {
				p := strings.Fields(line)
				if len(p) >= 2 {
					out = append(out, map[string]any{"name": p[0], "version": p[1], "package_manager": "pacman"})
				}
			}
		}
	} else if runtime.GOOS == "windows" {
		script := "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher | ConvertTo-Json -Compress"
		if b, e := exec.Command("powershell", "-NoProfile", "-Command", script).Output(); e == nil {
			var raw any
			if json.Unmarshal(b, &raw) == nil {
				rows := make([]map[string]any, 0)
				switch value := raw.(type) {
				case []any:
					for _, item := range value {
						if row, ok := item.(map[string]any); ok {
							rows = append(rows, row)
						}
					}
				case map[string]any:
					rows = append(rows, value)
				}
				for _, r := range rows {
					if name, ok := r["DisplayName"].(string); ok && name != "" {
						out = append(out, map[string]any{"name": name, "version": r["DisplayVersion"], "publisher": r["Publisher"], "package_manager": "windows-uninstall-registry"})
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		left := strings.ToLower(fmt.Sprint(out[i]["name"]))
		right := strings.ToLower(fmt.Sprint(out[j]["name"]))
		if left == right {
			return fmt.Sprint(out[i]["version"]) < fmt.Sprint(out[j]["version"])
		}
		return left < right
	})
	return out
}
// saveConfig saves the Agent configuration to its configured path.
func saveConfig(path string, cfg Config) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".agent-config-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(b); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	return nil
}
// defaultConfigPath returns the platform-specific default Agent configuration path.
func defaultConfigPath() string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = "C:\\ProgramData"
		}
		return filepath.Join(base, "Euryphos", "agent.json")
	}
	return "/etc/euryphos/agent.json"
}
// fatal logs a fatal error and terminates the Agent process.
func fatal(s string) { fmt.Fprintln(os.Stderr, s); os.Exit(1) }
