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
	"sync"
	"syscall"
	"strings"
	"time"

	"github.com/gitarman94/euryphos-agent/internal/agentstate"
)

type PendingForceCancel struct {
	RequestID string `json:"request_id"`
	JobID string `json:"job_id"`
	DeviceID string `json:"device_id"`
	ClaimID string `json:"claim_id"`
	Reason string `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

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
	Phase               string              `json:"phase"`
	Status              string              `json:"status,omitempty"`
	Result              map[string]any      `json:"result,omitempty"`
	Error               string              `json:"error,omitempty"`
	NATSResultMessageID string              `json:"nats_result_message_id,omitempty"`
	HeartbeatSequence   uint64              `json:"heartbeat_sequence,omitempty"`
	ProgressSequence    uint64              `json:"progress_sequence,omitempty"`
	PendingProgress     []PendingJobProgress `json:"pending_progress,omitempty"`
	ForceCancelRequestID string `json:"force_cancel_request_id,omitempty"`
	ForceCancelReason string `json:"force_cancel_reason,omitempty"`
	ForceCancelOutcome string `json:"force_cancel_outcome,omitempty"`
}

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
}

func (e *HTTPStatusError) Error() string {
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
	activeJobClaimID            string
	activeJobCancel             context.CancelFunc
	cfg                         Config
	http                        *http.Client
	agentHTTP                   *http.Client
	configPath                  string
	journal                     *agentstate.Journal
	nextInventoryAt             time.Time
	lastDeviceCertificateAttempt time.Time
	natsBootstrapEnrollment     bool
	heartbeatPayload            map[string]any
	natsWorkWake                 chan struct{}
	natsRuntime                 *agentNATSRuntime
}

// agentVersion is set by release builds with -ldflags. Source builds remain identifiable as dev.
var agentVersion = "dev"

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

func newHTTPClient() *http.Client {
	return newHTTPClientWithRoots(nil)
}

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

func normalizeJobTimeoutSeconds(value int) int {
	const defaultSeconds = 4 * 60 * 60
	if value < 60 || value > 24*60*60 {
		return defaultSeconds
	}
	return value
}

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
	initialDelay, err := randomScheduleDelay(staggerWindow)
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
	if err := loadPendingJobFromJournal(c); err != nil {
		fatal("Could not recover encrypted local Agent state: " + err.Error())
	}
	if err := ensureEndpointDeviceIdentity(*configPath, &c.cfg); err != nil {
		fatal("Endpoint device identity preparation failed: " + err.Error())
	}
	if err := c.persistAgentConfig(); err != nil {
		fatal("Could not persist endpoint device identity paths: " + err.Error())
	}
	if natsRuntimeConfigured() {
		natsRuntime, err := startAgentNATSRuntime(serviceCtx, c)
		if err != nil {
			fatal("Could not configure Agent NATS runtime: " + err.Error())
		}
		c.natsRuntime = natsRuntime
		defer func() {
			if err := natsRuntime.Close(); err != nil {
				fmt.Fprintln(os.Stderr, "Euryphos Agent NATS shutdown:", err)
			}
		}()
		fmt.Fprintln(os.Stderr, "Euryphos Agent NATS: persistent device-authenticated session manager started")
	}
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
func (c *Client) reconcileForceCancelJournal(ctx context.Context) error {
	if c==nil||c.journal==nil{return nil}
	keys,err:=c.journal.KeysWithPrefix(agentNATSJobCancelJournalPrefix)
	if err!=nil{return err}
	for _,key:=range keys {
		var message agentNATSJobCancelMessage
		found,err:=c.journal.GetJSON(key,&message)
		if err!=nil{return err}
		if !found{continue}
		if key!=agentNATSJobCancelJournalPrefix+message.RequestID||
			message.DeviceID!=c.cfg.DeviceID||
			!agentNATSResultUUIDPattern.MatchString(message.RequestID)||
			!agentNATSResultUUIDPattern.MatchString(message.JobID)||
			(message.ClaimID!=""&&!agentNATSResultUUIDPattern.MatchString(message.ClaimID)) {
			return errors.New("encrypted Force cancel record has invalid identity binding")
		}
		pending:=c.cfg.PendingJob
		if pending!=nil&&pending.ID==message.JobID&&pending.ClaimID==message.ClaimID {
			c.jobStateMu.Lock()
			pending.ForceCancelRequestID=message.RequestID
			pending.ForceCancelReason=message.Reason
			persistErr:=c.persistConfig()
			c.jobStateMu.Unlock()
			if persistErr!=nil{return fmt.Errorf("persist recovered Force cancel binding: %w",persistErr)}
			switch pending.Phase {
			case "received","starting":
				if err:=c.finishForceCancelBeforeStart(ctx,pending,"Force cancel was recovered before the action started: "+message.Reason);err!=nil{return err}
			case "executing":
				// After process restart there is no safe way to prove the prior
				// process tree has stopped. Never rerun the action or claim it was
				// stopped; report an unknown/failed cancellation outcome.
				pending.Status="failed"
				pending.Error="agent_interrupted_outcome_unknown"
				pending.Result=map[string]any{"message":"The Agent restarted while this instruction was executing. The matching process tree could not be verified or safely reattached, so Force cancel termination is unconfirmed and the action will not be repeated."}
				pending.ForceCancelOutcome="failed"
				pending.Phase="reporting"
				c.jobStateMu.Lock()
				persistErr=c.persistConfig()
				c.jobStateMu.Unlock()
				if persistErr!=nil{return fmt.Errorf("persist interrupted Force cancel outcome: %w",persistErr)}
				if err:=c.reportPendingJob(ctx);err!=nil{return fmt.Errorf("report interrupted Force cancel outcome: %w",err)}
			case "reporting":
				// The persisted terminal result is authoritative. The reporting
				// path records it before acknowledging the cancellation request.
			default:
				return fmt.Errorf("unknown pending job phase %q while reconciling Force cancel",pending.Phase)
			}
			continue
		}

		// A Force cancel can outlive the local job journal (for example, the
		// Agent process was reinstalled). Ask the Server whether this exact
		// request is still active. If so, report an unconfirmed outcome rather
		// than silently forgetting it or claiming the process was stopped.
		var resolution forceCancelClaimResolution
		path:="/api/v1/devices/"+c.cfg.DeviceID+"/jobs/"+message.JobID+"/claims/"+message.ClaimID
		if err:=c.request(ctx,http.MethodGet,path,nil,&resolution,c.cfg.DeviceToken);err!=nil {
			return fmt.Errorf("resolve orphaned Force cancel %s: %w",message.RequestID,err)
		}
		if resolution.JobID!=""&&(resolution.JobID!=message.JobID||resolution.DeviceID!=c.cfg.DeviceID||resolution.ClaimID!=message.ClaimID) {
			return errors.New("orphaned Force cancel resolution identity mismatch")
		}
		if resolution.JournalAction=="force_cancel"&&resolution.CancelRequestID==message.RequestID {
			var ack struct { Status string `json:"status"`; Outcome string `json:"outcome"` }
			outcomePath:="/api/v1/devices/"+c.cfg.DeviceID+"/jobs/"+message.JobID+"/cancellations/"+message.RequestID+"/outcome"
			body:=map[string]any{
				"claim_id":message.ClaimID,"outcome":"failed",
				"detail":"The Agent has no matching pending execution journal after restart; termination cannot be confirmed.",
			}
			if err:=c.request(ctx,http.MethodPost,outcomePath,body,&ack,c.cfg.DeviceToken);err!=nil {
				return fmt.Errorf("report orphaned Force cancel %s: %w",message.RequestID,err)
			}
			if (ack.Status!="recorded"&&ack.Status!="already_recorded")||ack.Outcome!="failed" {
				return errors.New("orphaned Force cancel acknowledgement did not confirm failed/unconfirmed outcome")
			}
		}
		if err:=c.journal.Delete(key);err!=nil{return fmt.Errorf("retire reconciled orphan Force cancel %s: %w",message.RequestID,err)}
	}
	return nil
}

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
	heartbeat := c.heartbeatData()
	if err := c.request(ctx, "POST", "/api/v1/devices/"+c.cfg.DeviceID+"/heartbeat", heartbeat, nil, c.cfg.DeviceToken); err != nil {
		return err
	}
	if err := c.reconcileCancellationTombstones(ctx); err != nil {
		return fmt.Errorf("reconcile retired job claims before ordinary work: %w", err)
	}
	if err := c.reconcileForceCancelJournal(ctx); err != nil {
		return fmt.Errorf("reconcile Force cancel requests before ordinary work: %w", err)
	}
	if runtime.GOOS == "linux" && c.cfg.DeviceCertificateFile != "" &&
		(c.lastDeviceCertificateAttempt.IsZero() || time.Since(c.lastDeviceCertificateAttempt) >= 5*time.Minute) {
		c.lastDeviceCertificateAttempt = time.Now()
		if err := c.ensureEndpointDeviceCertificate(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "Euryphos endpoint certificate:", err)
		}
	}
	// A persisted job always takes precedence over a new poll. In particular,
	// a job interrupted during execution is reported as uncertain rather than
	// silently executed again after an agent restart.
	if c.cfg.PendingJob != nil {
		return c.resumePendingJob(ctx)
	}

	inboxSnapshot, err := c.natsInboxSnapshot()
	if err != nil {
		return fmt.Errorf("snapshot encrypted NATS inbox before authoritative claim poll: %w", err)
	}

	var next struct {
		Job *struct {
			ID      string         `json:"id"`
			Action  string         `json:"action"`
			ClaimID string         `json:"claim_id"`
			Attempt int            `json:"attempt"`
			Payload map[string]any `json:"payload"`
		} `json:"job"`
	}
	if err := c.request(ctx, "GET", "/api/v1/devices/"+c.cfg.DeviceID+"/jobs/next", nil, &next, c.cfg.DeviceToken); err != nil {
		return err
	}
	if next.Job != nil {
		if len(next.Job.ClaimID) != 36 {
			return errors.New("server returned a job without a valid delivery claim ID")
		}
		pending := &PendingJob{
			ID: next.Job.ID, ClaimID: next.Job.ClaimID, Action: next.Job.Action,
			Attempt: next.Job.Attempt, Phase: "received",
		}
		c.cfg.PendingJob = pending
		if err := c.persistConfig(); err != nil {
			c.cfg.PendingJob = nil
			return fmt.Errorf("persist received job before execution: %w", err)
		}
		if err := c.clearNATSInboxSnapshot(inboxSnapshot); err != nil {
			return err
		}
		return c.runClaimedJob(ctx, next.Job.Payload)
	}
	if err := c.clearNATSInboxSnapshot(inboxSnapshot); err != nil {
		return err
	}

	if c.nextInventoryAt.IsZero() || !time.Now().Before(c.nextInventoryAt) {
		if err := c.uploadInventory(ctx); err != nil {
			return err
		}
		c.scheduleNextInventory()
	}
	return nil
}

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

func (c *Client) uploadInventory(ctx context.Context) error {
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
	for _, item := range items {
		if err := c.request(ctx, "POST", "/api/v1/devices/"+c.cfg.DeviceID+"/inventory", map[string]any{
			"category": item.name, "payload": item.data, "observed_at": time.Now().UTC(),
		}, nil, c.cfg.DeviceToken); err != nil {
			return err
		}
	}
	return nil
}
func (c *Client) execute(ctx context.Context, id, claimID, action string, payload map[string]any) error {
	if len(claimID) != 36 {
		return errors.New("server returned a job without a valid delivery claim ID")
	}
	state, result, failureCode := executeAction(ctx, action, payload)
	return c.submitJobResult(ctx, id, claimID, state, result, failureCode)
}

func executeAction(ctx context.Context, action string, payload map[string]any) (string, map[string]any, string) {
	return executeActionWithPatchExecutor(ctx, action, payload, patchAction)
}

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

type forceCancelClaimResolution struct {
	JournalAction string `json:"journal_action"`
	CancelRequestID string `json:"cancel_request_id"`
	CancelReason string `json:"cancel_reason"`
	JobID string `json:"job_id"`
	DeviceID string `json:"device_id"`
	ClaimID string `json:"claim_id"`
}

func (c *Client) forceCancelForClaim(ctx context.Context,pending *PendingJob) (bool,error) {
	if c==nil||pending==nil{return false,errors.New("pending job required for Force cancel reconciliation")}
	var resolution forceCancelClaimResolution
	path:="/api/v1/devices/"+c.cfg.DeviceID+"/jobs/"+pending.ID+"/claims/"+pending.ClaimID
	if err:=c.request(ctx,http.MethodGet,path,nil,&resolution,c.cfg.DeviceToken);err!=nil{return false,err}
	if resolution.JobID!="" && (resolution.JobID!=pending.ID||resolution.DeviceID!=c.cfg.DeviceID||resolution.ClaimID!=pending.ClaimID) {
		return false,errors.New("Force cancel claim-resolution identity mismatch")
	}
	if resolution.JournalAction!="force_cancel" {
		return false,nil
	}
	if !agentNATSResultUUIDPattern.MatchString(resolution.CancelRequestID)||resolution.CancelReason==""||
		strings.TrimSpace(resolution.CancelReason)!=resolution.CancelReason||len(resolution.CancelReason)>agentNATSJobCancelMaxReason {
		return false,errors.New("Server returned an invalid Force cancel request identity or reason")
	}
	c.jobStateMu.Lock()
	defer c.jobStateMu.Unlock()
	if c.cfg.PendingJob!=pending||pending.ID==""||pending.ClaimID=="" {
		return false,errors.New("pending job changed during Force cancel resolution")
	}
	pending.ForceCancelRequestID=resolution.CancelRequestID
	pending.ForceCancelReason=resolution.CancelReason
	if pending.ForceCancelOutcome=="" {
		pending.ForceCancelOutcome="not_started"
	}
	if err:=c.persistConfig();err!=nil{return false,fmt.Errorf("persist Server-authorized Force cancel: %w",err)}
	return true,nil
}

func (c *Client) reportPendingForceCancelOutcome(ctx context.Context,pending *PendingJob) error {
	if c==nil||pending==nil||pending.ForceCancelRequestID=="" { return nil }
	outcome:=pending.ForceCancelOutcome
	if outcome=="" {
		switch pending.Status {
		case "cancelled":
			outcome="stopped"
		case "succeeded","failed":
			outcome="already_completed"
		default:
			outcome="failed"
		}
	}
	detail:="Agent reconciled the Force cancel request."
	if message,ok:=pending.Result["message"].(string);ok&&message!="" { detail=message }
	var ack struct { Status string `json:"status"`; Outcome string `json:"outcome"` }
	path:="/api/v1/devices/"+c.cfg.DeviceID+"/jobs/"+pending.ID+"/cancellations/"+pending.ForceCancelRequestID+"/outcome"
	body:=map[string]any{"claim_id":pending.ClaimID,"outcome":outcome,"detail":detail}
	if err:=c.request(ctx,http.MethodPost,path,body,&ack,c.cfg.DeviceToken);err!=nil {
		return fmt.Errorf("report actual Force cancel outcome: %w",err)
	}
	if (ack.Status!="recorded"&&ack.Status!="already_recorded")||ack.Outcome!=outcome {
		return errors.New("Server Force cancel outcome acknowledgement does not match the pending request")
	}
	if c.journal!=nil {
		if err:=c.journal.Delete(agentNATSJobCancelJournalPrefix+pending.ForceCancelRequestID);err!=nil {
			return fmt.Errorf("retire acknowledged Force cancel journal: %w",err)
		}
	}
	return nil
}

func (c *Client) finishForceCancelBeforeStart(ctx context.Context,pending *PendingJob,reason string) error {
	if pending==nil||pending.ForceCancelRequestID=="" {
		return errors.New("Force cancel request is not attached to the pending job")
	}
	pending.Status="cancelled"
	pending.Error="force_cancelled_before_start"
	pending.Result=map[string]any{"message":reason}
	pending.ForceCancelOutcome="not_started"
	pending.Phase="reporting"
	c.jobStateMu.Lock()
	persistErr:=c.persistConfig()
	c.jobStateMu.Unlock()
	if persistErr!=nil{return fmt.Errorf("persist Force cancel before-start outcome: %w",persistErr)}
	return c.reportPendingJob(ctx)
}

func (c *Client) runClaimedJob(ctx context.Context, payload map[string]any) error {
	pending := c.cfg.PendingJob
	if pending == nil || pending.Phase != "received" {
		return errors.New("no newly received job is available for execution")
	}

	// Query the authoritative claim before start acknowledgement. This closes
	// the race where Force cancel committed in SQL immediately before the
	// Agent received/polled the job but before its NATS control was observed.
	if pending.ForceCancelRequestID=="" {
		requested,err:=c.forceCancelForClaim(ctx,pending)
		if err!=nil{return fmt.Errorf("check Force cancel before job start: %w",err)}
		if requested {
			return c.finishForceCancelBeforeStart(ctx,pending,"Force cancel was requested before this Agent started the action.")
		}
	}
	if pending.ForceCancelRequestID!="" {
		return c.finishForceCancelBeforeStart(ctx,pending,pending.ForceCancelReason)
	}

	jobCtx, cancelJob := context.WithCancel(ctx)
	if err:=c.registerActiveJob(pending.ID,pending.ClaimID,cancelJob);err!=nil {
		cancelJob()
		return err
	}
	defer func(){ cancelJob(); c.unregisterActiveJob(pending.ID,pending.ClaimID) }()

	pending.Phase = "starting"
	if err := c.persistConfig(); err != nil {
		pending.Phase = "received"
		return fmt.Errorf("persist job start phase before acknowledgement: %w", err)
	}
	if jobCtx.Err()!=nil||pending.ForceCancelRequestID!="" {
		return c.finishForceCancelBeforeStart(ctx,pending,pending.ForceCancelReason)
	}
	// Tell the Server this claim is now owned by an executing Agent before
	// starting work. The Server rejects a start that races an accepted cancel.
	if err := c.submitJobResult(jobCtx, pending.ID, pending.ClaimID, "started",
		map[string]any{"message": "Agent accepted execution"}, ""); err != nil {
		if c.isClaimConflict(err) {
			requested,reconcileErr:=c.forceCancelForClaim(ctx,pending)
			if reconcileErr!=nil{return fmt.Errorf("reconcile Force cancel after start conflict: %w",reconcileErr)}
			if requested {
				return c.finishForceCancelBeforeStart(ctx,pending,pending.ForceCancelReason)
			}
			retired, reconcileErr := c.retirePendingJobAfterServerResolution(ctx, pending)
			if reconcileErr == nil && retired { return nil }
			if reconcileErr != nil { return fmt.Errorf("acknowledge job start: %w (claim reconciliation: %v)", err, reconcileErr) }
		}
		return fmt.Errorf("acknowledge job start: %w", err)
	}
	pending.Phase = "executing"
	if err := c.persistConfig(); err != nil {
		return fmt.Errorf("persist job execution phase before action: %w", err)
	}

	stopHeartbeat := c.startJobHeartbeat(jobCtx, pending, 30*time.Second)
	_ = c.reportJobProgress(jobCtx, pending, "preparing", "The Agent accepted the job and is preparing execution.")
	_ = c.reportJobProgress(jobCtx, pending, "executing", "The requested action is executing.")
	var state, failureCode string
	var result map[string]any
	if pending.Action == "inventory.refresh" {
		if err := c.uploadInventory(jobCtx); err != nil {
			state = "failed"
			failureCode = "inventory_refresh_failed"
			result = map[string]any{"message": err.Error()}
		} else {
			c.scheduleNextInventory()
			state = "succeeded"
			result = map[string]any{"message": "Inventory refreshed"}
		}
	} else {
		state, result, failureCode = executeAction(jobCtx, pending.Action, payload)
	}
	c.jobStateMu.Lock()
	forceCancelID:=pending.ForceCancelRequestID
	c.jobStateMu.Unlock()
	if jobCtx.Err()!=nil && forceCancelID!="" {
		state="cancelled"
		failureCode="force_cancelled"
		result=map[string]any{"message":"The matching action context was cancelled by an authenticated Force cancel request."}
		pending.ForceCancelOutcome="stopped"
	} else if ctx.Err()!=nil {
		state="failed"
		failureCode="agent_interrupted_outcome_unknown"
		result=map[string]any{
			"message":"The job execution deadline expired before a confirmed result. The action was not automatically repeated because its outcome may be unknown.",
		}
	} else if forceCancelID!="" {
		// Completion won the race: the terminal job result will be reported
		// unchanged and the separate cancel request records already_completed.
		pending.ForceCancelOutcome="already_completed"
	}
	stopHeartbeat()
	pending.Status=state
	pending.Result=result
	pending.Error=failureCode
	pending.Phase="reporting"
	c.jobStateMu.Lock()
	persistErr:=c.persistConfig()
	c.jobStateMu.Unlock()
	if persistErr!=nil{return fmt.Errorf("persist job result before reporting: %w",persistErr)}
	_ = c.reportJobProgress(ctx,pending,"reporting","Execution returned an outcome; preparing the result report.")
	return c.reportPendingJob(ctx)
}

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
				_ = c.request(deviceCtx, "POST", "/api/v1/devices/"+c.cfg.DeviceID+"/heartbeat",
					c.heartbeatData(), nil, c.cfg.DeviceToken)
				deviceCancel()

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

func (c *Client) resumePendingJob(ctx context.Context) error {
	pending := c.cfg.PendingJob
	if pending == nil {
		return nil
	}
	// Recheck the claim before interpreting a persisted phase. This covers
	// the case where Force cancel committed while the Agent was offline and
	// its NATS control has not yet arrived after reconnect.
	if pending.ForceCancelRequestID=="" && (pending.Phase=="received"||pending.Phase=="starting"||pending.Phase=="executing") {
		requested,err:=c.forceCancelForClaim(ctx,pending)
		if err!=nil{return fmt.Errorf("resolve Force cancel for recovered job: %w",err)}
		if requested {
			if pending.Phase=="received"||pending.Phase=="starting" {
				return c.finishForceCancelBeforeStart(ctx,pending,"Force cancel was recovered before this Agent resumed the action: "+pending.ForceCancelReason)
			}
			pending.Status="failed"
			pending.Error="agent_interrupted_outcome_unknown"
			pending.Result=map[string]any{"message":"The Agent restarted while the instruction was executing and the Server has a pending Force cancel. The prior process tree cannot be verified or safely reattached, so termination is unconfirmed and the action will not be repeated."}
			pending.ForceCancelOutcome="failed"
			pending.Phase="reporting"
			if err:=c.persistConfig();err!=nil{return fmt.Errorf("persist interrupted Force cancel outcome: %w",err)}
			return c.reportPendingJob(ctx)
		}
	}
	if pending.ForceCancelRequestID!="" {
		if pending.Phase=="received"||pending.Phase=="starting" {
			return c.finishForceCancelBeforeStart(ctx,pending,"Force cancel was recovered before this Agent started the action: "+pending.ForceCancelReason)
		}
		if pending.Phase=="executing" {
			pending.Status="failed"
			pending.Error="agent_interrupted_outcome_unknown"
			pending.Result=map[string]any{"message":"The Agent restarted while the instruction was executing. The matching process tree cannot be verified after restart; Force cancel termination is unconfirmed and the action will not be repeated."}
			pending.ForceCancelOutcome="failed"
			pending.Phase="reporting"
			if err:=c.persistConfig();err!=nil{return fmt.Errorf("persist interrupted Force cancel outcome: %w",err)}
			return c.reportPendingJob(ctx)
		}
	}
	if pending.Phase == "received" {
		// A received claim has not passed the start acknowledgement. If its
		// receive lease was reclaimed while this agent was offline, the server
		// can authorize retiring this unstarted local entry.
		retired, err := c.retirePendingJobAfterServerResolution(ctx, pending)
		if err != nil {
			return fmt.Errorf("reconcile unstarted job claim: %w", err)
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
		if err := c.submitJobResult(ctx, pending.ID, pending.ClaimID, "started",
			map[string]any{"message": "Agent recovered the start acknowledgement"}, ""); err != nil {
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
	// The agent may have stopped before the action began or after the action
	// took effect but before its result was durably saved. Without a local
	// execution journal it is unsafe to replay, so record an uncertain failure.
	pending.Status = "failed"
	pending.Error = "agent_interrupted_outcome_unknown"
	pending.Result = map[string]any{
		"message": "The agent restarted with an unfinished delivery. Its execution outcome is unknown, so the action was not automatically repeated.",
	}
	pending.Phase = "reporting"
	if err := c.persistConfig(); err != nil {
		return fmt.Errorf("persist interrupted job outcome: %w", err)
	}
	return c.reportPendingJob(ctx)
}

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
	// A terminal job result proves its execution state, but it does not by
	// itself complete the separately audited Force cancel request. Keep the
	// pending job journal until the Server has recorded that actual outcome.
	if pending.ForceCancelRequestID!="" {
		if err:=c.reportPendingForceCancelOutcome(ctx,pending);err!=nil{return err}
	}
	c.cfg.PendingJob = nil
	if err := c.persistConfig(); err != nil {
		c.cfg.PendingJob = pending
		return fmt.Errorf("clear completed job journal: %w", err)
	}
	return nil
}

func (c *Client) submitJobResult(ctx context.Context, id, claimID, state string, result map[string]any, failureCode string) error {
	body := map[string]any{"claim_id": claimID, "status": state, "result": result}
	if state == "failed" && failureCode != "" {
		body["error"] = failureCode
	}
	return c.request(ctx, "POST", "/api/v1/devices/"+c.cfg.DeviceID+"/jobs/"+id+"/result", body, nil, c.cfg.DeviceToken)
}


func (c *Client) isClaimConflict(err error) bool {
	var statusErr *HTTPStatusError
	return errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusConflict
}

// retirePendingJobAfterServerResolution may clear only the exact persisted
// claim after the server returns an explicit administrator resolution, or
// confirms that a received/starting claim was superseded before execution.
// It never replays the old action.
func (c *Client) retirePendingJobAfterServerResolution(ctx context.Context, pending *PendingJob) (bool, error) {
	if pending == nil || c.cfg.PendingJob == nil ||
		c.cfg.PendingJob.ID != pending.ID || c.cfg.PendingJob.ClaimID != pending.ClaimID {
		return false, errors.New("persisted job journal changed during claim reconciliation")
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

func claimTombstoneKey(jobID, claimID string) string {
	return "claim_tombstone:" + jobID + ":" + claimID
}

func (c *Client) persistClaimTombstone(pending *PendingJob, journalAction string) error {
	if c.journal == nil {
		return nil // Legacy unit tests without a durable journal.
	}
	if pending == nil || strings.TrimSpace(pending.ID) == "" || len(pending.ClaimID) != 36 ||
		strings.ContainsAny(pending.ID, "/\\") || strings.ContainsAny(pending.ClaimID, "/\\") {
		return errors.New("cannot persist a tombstone for an invalid job claim")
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
		if key != claimTombstoneKey(tombstone.JobID, tombstone.ClaimID) ||
			strings.TrimSpace(tombstone.JobID) == "" || len(tombstone.ClaimID) != 36 ||
			strings.ContainsAny(tombstone.JobID, "/\\") || strings.ContainsAny(tombstone.ClaimID, "/\\") {
			return errors.New("encrypted claim tombstone has an invalid identity binding")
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

func (c *Client) persistAgentConfig() error {
	if c.configPath == "" {
		return nil
	}
	config := c.cfg
	config.PendingJob = nil
	return saveConfig(c.configPath, config)
}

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

func controlService(ctx context.Context, payload map[string]any) (map[string]any, error) {
	serviceName := strings.TrimSpace(fmt.Sprint(payload["service_name"]))
	operation := strings.ToLower(strings.TrimSpace(fmt.Sprint(payload["operation"])))
	if err := validateServiceControl(serviceName, operation); err != nil {
		return nil, err
	}
	commandContext, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()

	var command *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("systemctl"); err != nil {
			return nil, errors.New("systemctl is unavailable on this endpoint")
		}
		command = exec.CommandContext(commandContext, "systemctl", operation, serviceName)
	case "windows":
		scriptName := strings.ReplaceAll(serviceName, "'", "''")
		script := "$ErrorActionPreference='Stop'; $serviceName='" + scriptName + "'; " 
		switch operation {
		case "start":
			script += "Start-Service -Name $serviceName -ErrorAction Stop"
		case "stop":
			script += "Stop-Service -Name $serviceName -ErrorAction Stop"
		case "restart":
			script += "Restart-Service -Name $serviceName -ErrorAction Stop"
		case "enable":
			script += "Set-Service -Name $serviceName -StartupType Automatic -ErrorAction Stop"
		case "disable":
			script += "Set-Service -Name $serviceName -StartupType Disabled -ErrorAction Stop"
		}
		command = exec.CommandContext(commandContext, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	default:
		return nil, errors.New("service control is unsupported on this platform")
	}
	var output bytes.Buffer
	command.Stdout=&output
	command.Stderr=&output
	err:=runProcessTree(commandContext,command)
	if err != nil {
		detail := strings.TrimSpace(output.String())
		if detail != "" && len(detail) > 512 {
			detail = detail[:512]
		}
		if detail != "" {
			return nil, fmt.Errorf("service %s %s failed: %s", serviceName, operation, detail)
		}
		return nil, fmt.Errorf("service %s %s failed: %w", serviceName, operation, err)
	}
	return map[string]any{
		"service_name": serviceName,
		"operation": operation,
		"platform": runtime.GOOS,
		"status": "succeeded",
	}, nil
}
func (c *Client) request(ctx context.Context, method, path string, body, out any, bearer string) error {
	requestBase := c.cfg.ServerURL
	requestClient := c.http
	useDeviceMTLS := c.cfg.AgentAPIURL != "" && strings.HasPrefix(path, "/api/v1/devices/") && !strings.HasSuffix(path, "/identity/certificate")
	if useDeviceMTLS {
		if c.agentHTTP == nil {
			client, err := newDeviceMTLSHTTPClient(c.cfg)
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
		return &HTTPStatusError{StatusCode: res.StatusCode, Path: path}
	}
	if out != nil {
		return json.NewDecoder(res.Body).Decode(out)
	}
	return nil
}
func heartbeatInfo() map[string]any {
	host, _ := os.Hostname()
	return map[string]any{"hostname": host, "os_family": runtime.GOOS, "os_version": operatingSystemVersion()}
}

// heartbeatData caches OS metadata so the 30-second heartbeat does not spawn
// platform inspection commands on every poll.
func (c *Client) heartbeatData() map[string]any {
	if c.heartbeatPayload == nil {
		c.heartbeatPayload = heartbeatInfo()
	}
	return c.heartbeatPayload
}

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
func fatal(s string) { fmt.Fprintln(os.Stderr, s); os.Exit(1) }
