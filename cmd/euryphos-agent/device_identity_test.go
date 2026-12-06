package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func makeSecureIdentityTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}



func TestEnrollUsesRestrictedBootstrapAndPersistsOnlyDeviceCredentials(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed endpoint identity storage is Linux-only")
	}
	const bootstrap = "0123456789abcdef0123456789abcdef-bootstrap"
	const deviceID = "device_bootstrap_123"
	const deviceToken = "server-issued-device-token"

	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/enrollment" {
			t.Errorf("unexpected enrollment request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+bootstrap {
			t.Errorf("Authorization = %q, want restricted bootstrap bearer", got)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode enrollment body: %v", err)
		}
		for _, forbidden := range []string{"username", "password", "token", "device_token", "bootstrap_token"} {
			if _, exists := body[forbidden]; exists {
				t.Errorf("enrollment body must not contain %q", forbidden)
			}
		}
		for _, required := range []string{"hostname", "os_family", "os_version"} {
			value, exists := body[required]
			if !exists || strings.TrimSpace(fmt.Sprint(value)) == "" {
				t.Errorf("enrollment body is missing %q", required)
			}
		}
		if body["os_family"] != "linux" {
			t.Errorf("os_family = %v, want linux", body["os_family"])
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_id": deviceID, "device_token": deviceToken, "status": "approved",
		})
	}))
	defer server.Close()

	t.Setenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN", bootstrap)
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	httpClient := newHTTPClientWithRoots(roots)
	client := &Client{
		cfg: Config{ServerURL: server.URL},
		http: httpClient,
		configPath: configPath,
	}
	if err := client.enroll(configPath); err != nil {
		t.Fatalf("restricted bootstrap enrollment failed: %v", err)
	}
	if requests != 1 {
		t.Fatalf("enrollment endpoint received %d requests, want 1", requests)
	}
	if _, exists := os.LookupEnv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN"); exists {
		t.Fatal("temporary bootstrap credential remained in the Agent process environment")
	}
	if client.cfg.DeviceID != deviceID || client.cfg.DeviceToken != deviceToken {
		t.Fatalf("unexpected persisted device identity: id=%q token=%q", client.cfg.DeviceID, client.cfg.DeviceToken)
	}

	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	configText := string(configBytes)
	for _, secret := range []string{bootstrap, "EURYPHOS_AGENT_BOOTSTRAP_TOKEN", "username", "password", "bootstrap_token"} {
		if strings.Contains(configText, secret) {
			t.Fatalf("Agent config persisted bootstrap or legacy enrollment data %q", secret)
		}
	}
	if !strings.Contains(configText, deviceID) || !strings.Contains(configText, deviceToken) {
		t.Fatal("Agent config did not persist its unique Server-issued device identity")
	}
}

func TestEnrollRejectsInvalidBootstrapAndClearsEnvironment(t *testing.T) {
	t.Setenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN", "too-short")
	client := &Client{http: &http.Client{}}
	err := client.enroll(filepath.Join(t.TempDir(), "agent.json"))
	if err == nil || !strings.Contains(err.Error(), "32 to 256 characters") {
		t.Fatalf("invalid bootstrap credential was not rejected clearly: %v", err)
	}
	if _, exists := os.LookupEnv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN"); exists {
		t.Fatal("invalid temporary bootstrap credential remained in the Agent process environment")
	}
}

func TestGenerateEndpointDeviceCSRUsesExactDeviceURI(t *testing.T) {
	deviceID := "device_abc-123"
	privateKeyPEM, csrPEM, err := generateEndpointDeviceCSR(deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateEndpointDeviceCSR(deviceID, privateKeyPEM, csrPEM); err != nil {
		t.Fatalf("generated CSR did not validate: %v", err)
	}
	if strings.Contains(string(privateKeyPEM), "CERTIFICATE REQUEST") {
		t.Fatal("private key PEM unexpectedly contains a CSR")
	}
	request, err := parseEndpointCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	if request.Subject.CommonName != deviceCSRCommonName {
		t.Fatalf("unexpected CSR common name: %q", request.Subject.CommonName)
	}
	wantURI := "urn:euryphos:device:" + deviceID
	if len(request.URIs) != 1 || request.URIs[0].String() != wantURI {
		t.Fatalf("CSR URI SAN mismatch: got %v, want %q", request.URIs, wantURI)
	}
	if len(request.DNSNames) != 0 || len(request.IPAddresses) != 0 || len(request.EmailAddresses) != 0 {
		t.Fatal("endpoint CSR must not contain DNS, IP or email SANs")
	}
	publicKey, ok := request.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		t.Fatal("endpoint CSR must use ECDSA P-256")
	}
}

func TestGenerateEndpointDeviceCSRRejectsInvalidDeviceIDs(t *testing.T) {
	for _, deviceID := range []string{"", "../device", "device/other", "_leading", "-leading", "device..bad", "device with spaces", strings.Repeat("a", 129)} {
		t.Run(deviceID, func(t *testing.T) {
			if _, _, err := generateEndpointDeviceCSR(deviceID); err == nil {
				t.Fatalf("invalid device ID %q was accepted", deviceID)
			}
		})
	}
}

func TestValidateEndpointDeviceCSRRejectsDifferentDeviceAndKey(t *testing.T) {
	privateKeyPEM, csrPEM, err := generateEndpointDeviceCSR("device_original")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateEndpointDeviceCSR("device_other", privateKeyPEM, csrPEM); err == nil {
		t.Fatal("CSR for a different device ID was accepted")
	}

	otherPrivateKey, _, err := generateEndpointDeviceCSR("device_original")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateEndpointDeviceCSR("device_original", otherPrivateKey, csrPEM); err == nil {
		t.Fatal("CSR paired with a different private key was accepted")
	}
}

func TestValidateEndpointDeviceCSRRejectsTamperingAndExtraSAN(t *testing.T) {
	privateKeyPEM, csrPEM, err := generateEndpointDeviceCSR("device_abc123")
	if err != nil {
		t.Fatal(err)
	}
	badCSR := append([]byte(nil), csrPEM...)
	badCSR[len(badCSR)/2] ^= 1
	if err := validateEndpointDeviceCSR("device_abc123", privateKeyPEM, badCSR); err == nil {
		t.Fatal("tampered CSR was accepted")
	}

	privateKey, err := parseEndpointPrivateKey(privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	request := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: deviceCSRCommonName},
		URIs:     []*url.URL{{Scheme: "urn", Opaque: "euryphos:device:device_abc123"}},
		DNSNames: []string{"attacker.example"},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, request, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	extraSANCSR := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if err := validateEndpointDeviceCSR("device_abc123", privateKeyPEM, extraSANCSR); err == nil {
		t.Fatal("CSR with an additional DNS SAN was accepted")
	}
}

func TestEnsureEndpointDeviceIdentityCreatesProtectedPairAndIsIdempotent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device identity storage is Linux-only until native Windows/macOS key protection is implemented")
	}
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	cfg := Config{DeviceID: "device_abc123", DeviceToken: "bearer-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.DevicePrivateKeyFile == "" || cfg.DeviceCSRFile == "" {
		t.Fatal("identity paths were not added to the config")
	}
	keyInfo, err := os.Stat(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	csrInfo, err := os.Stat(cfg.DeviceCSRFile)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if keyInfo.Mode().Perm() != 0600 || csrInfo.Mode().Perm() != 0600 {
			t.Fatalf("identity files must be mode 0600, got key=%#o CSR=%#o", keyInfo.Mode().Perm(), csrInfo.Mode().Perm())
		}
		dirInfo, err := os.Stat(filepath.Dir(cfg.DevicePrivateKeyFile))
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm()&0077 != 0 {
			t.Fatalf("identity directory is accessible by group/other: %#o", dirInfo.Mode().Perm())
		}
	}
	keyBefore, err := os.ReadFile(cfg.DevicePrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	csrBefore, err := os.ReadFile(cfg.DeviceCSRFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatalf("second run should validate existing identity: %v", err)
	}
	keyAfter, _ := os.ReadFile(cfg.DevicePrivateKeyFile)
	csrAfter, _ := os.ReadFile(cfg.DeviceCSRFile)
	if string(keyBefore) != string(keyAfter) || string(csrBefore) != string(csrAfter) {
		t.Fatal("idempotent identity preparation replaced existing key or CSR")
	}
}

func TestEnsureEndpointDeviceIdentityRejectsPartialPair(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device identity storage is Linux-only until native Windows/macOS key protection is implemented")
	}
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	keyPath, csrPath, err := endpointDeviceIdentityPaths(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{DeviceID: "device_abc123", DeviceToken: "bearer-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err == nil {
		t.Fatal("partial key/CSR state was silently replaced")
	}
	if _, err := os.Lstat(csrPath); !os.IsNotExist(err) {
		t.Fatal("partial identity recovery unexpectedly created a CSR")
	}
}

func TestEnsureEndpointDeviceIdentityRejectsSymlinkAndPathOverride(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device identity storage is Linux-only until native Windows/macOS key protection is implemented")
	}
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	keyPath, _, err := endpointDeviceIdentityPaths(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "outside-key.pem")
		if err := os.WriteFile(target, []byte("not-a-key"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, keyPath); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		cfg := Config{DeviceID: "device_abc123", DeviceToken: "bearer-token"}
		if err := ensureEndpointDeviceIdentity(configPath, &cfg); err == nil {
			t.Fatal("symlinked private key path was accepted")
		}
	}

	cfg := Config{
		DeviceID:             "device_abc123",
		DeviceToken:          "bearer-token",
		DevicePrivateKeyFile: filepath.Join(t.TempDir(), "other-key.pem"),
	}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err == nil {
		t.Fatal("config override of the protected private-key path was accepted")
	}
}

func TestEnsureEndpointDeviceIdentityRejectsSymlinkedParentDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device identity storage is Linux-only")
	}
	parent := t.TempDir()
	realDir := filepath.Join(parent, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(parent, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	cfg := Config{DeviceID: "device_abc123", DeviceToken: "bearer-token"}
	if err := ensureEndpointDeviceIdentity(filepath.Join(linkDir, "agent.json"), &cfg); err == nil {
		t.Fatal("identity preparation traversed a symlinked parent directory")
	}
}

func TestEnsureEndpointDeviceIdentityPersistsOnlyPathsInConfig(t *testing.T) {
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	cfg := Config{DeviceID: "device_abc123", DeviceToken: "bearer-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	if err := saveConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "PRIVATE KEY") || strings.Contains(string(data), "CERTIFICATE REQUEST") {
		t.Fatal("private key or CSR contents must never be stored in the JSON configuration")
	}
	var stored Config
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.DevicePrivateKeyFile != cfg.DevicePrivateKeyFile || stored.DeviceCSRFile != cfg.DeviceCSRFile {
		t.Fatal("JSON configuration did not persist the device identity file paths")
	}
}

func TestEnsureEndpointDeviceIdentityRejectsInsecureDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device identity storage is Linux-only until native Windows/macOS key protection is implemented")
	}
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory mode bits are not authoritative on Windows")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "agent.json")
	cfg := Config{DeviceID: "device_abc123", DeviceToken: "bearer-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err == nil {
		t.Fatal("identity generation in a group/world-accessible directory was accepted")
	}
}
