package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func makeSecureIdentityTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}



func TestEnrollRequiresNATSBootstrapAndDoesNotUseHTTPS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed endpoint identity storage is Linux-only")
	}
	const bootstrap = "0123456789abcdef0123456789abcdef-bootstrap"
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	t.Setenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN", bootstrap)
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	client := &Client{
		cfg: Config{ServerURL: server.URL},
		http: server.Client(),
		configPath: configPath,
		natsBootstrapEnrollment: true,
	}
	err := client.enroll(configPath)
	if err == nil || !strings.Contains(err.Error(), "NATS enrollment requires EURYPHOS_AGENT_NATS_URL") {
		t.Fatalf("missing NATS configuration was not rejected clearly: %v", err)
	}
	if requests != 0 {
		t.Fatalf("Agent attempted %d HTTPS enrollment requests; want zero", requests)
	}
	if _, exists := os.LookupEnv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN"); exists {
		t.Fatal("temporary bootstrap credential remained in the Agent process environment")
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("Agent wrote configuration after NATS bootstrap was unavailable: %v", err)
	}
}

func TestEnrollUnsupportedPlatformFailsBeforeNATSBootstrap(t *testing.T) {
	for _, goos := range []string{"windows", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			const bootstrap = "0123456789abcdef0123456789abcdef-bootstrap"
			t.Setenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN", bootstrap)
			configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
			client := &Client{natsBootstrapEnrollment: true}
			err := client.enrollForPlatform(configPath, goos)
			if err == nil || !strings.Contains(err.Error(), "currently Linux-only") {
				t.Fatalf("unsupported platform was not rejected during preflight: %v", err)
			}
			if _, exists := os.LookupEnv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN"); exists {
				t.Fatal("bootstrap credential remained in the process environment after platform rejection")
			}
			if client.cfg.DeviceID != "" || client.cfg.DeviceToken != "" {
				t.Fatalf("unsupported platform changed local enrollment credentials: %+v", client.cfg)
			}
			if _, err := os.Stat(configPath); !os.IsNotExist(err) {
				t.Fatalf("unsupported platform wrote a partial enrollment config: %v", err)
			}
		})
	}
}

func TestEnrollRejectsInvalidBootstrapAndClearsEnvironment(t *testing.T) {
	t.Setenv("EURYPHOS_AGENT_BOOTSTRAP_TOKEN", "too-short")
	client := &Client{natsBootstrapEnrollment: true, http: &http.Client{}}
	err := client.enrollForPlatform(filepath.Join(t.TempDir(), "agent.json"), "linux")
	if err == nil || !strings.Contains(err.Error(), "32 to 256 non-whitespace characters") {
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

func TestEnsureEndpointDeviceIdentityRejectsMissingKeyWhenCertificateExists(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file-backed device identity storage is Linux-only")
	}
	configPath := filepath.Join(makeSecureIdentityTestDir(t), "agent.json")
	cfg := Config{DeviceID: "device_abc123", DeviceToken: "bearer-token"}
	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err != nil {
		t.Fatal(err)
	}
	keyPath, csrPath, err := endpointDeviceIdentityPaths(configPath)
	if err != nil {
		t.Fatal(err)
	}
	certificatePath, err := endpointDeviceCertificatePath(configPath)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	certificate := endpointCertificateTestChain(t, cfg.DeviceID, privateKeyPEM, time.Now().UTC(), nil)
	if err := os.WriteFile(certificatePath, certificate, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(csrPath); err != nil {
		t.Fatal(err)
	}

	if err := ensureEndpointDeviceIdentity(configPath, &cfg); err == nil {
		t.Fatal("Agent silently generated a replacement key while an installed device certificate had lost its private key")
	}
	if _, err := os.Lstat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("missing active private key was unexpectedly recreated: %v", err)
	}
	if _, err := os.Lstat(csrPath); !os.IsNotExist(err) {
		t.Fatalf("missing historical CSR was unexpectedly recreated: %v", err)
	}
	storedCertificate, err := os.ReadFile(certificatePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(storedCertificate, certificate) {
		t.Fatal("fail-closed identity validation changed the installed certificate")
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
