package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
)

const natsBootstrapProtocolVersion = 1

type natsBootstrapEnrollmentRequest struct {
	ProtocolVersion int    `json:"protocol_version"`
	Hostname        string `json:"hostname"`
	OSFamily        string `json:"os_family"`
	OSVersion       string `json:"os_version"`
}

type natsBootstrapEnrollmentResponse struct {
	ProtocolVersion int    `json:"protocol_version"`
	Status          string `json:"status,omitempty"`
	DeviceID        string `json:"device_id,omitempty"`
	DeviceToken     string `json:"device_token,omitempty"`
	Error           string `json:"error,omitempty"`
}

// agentNATSBootstrapConfigFromEnvironment loads non-secret broker transport
// settings. They are currently provisioned through the environment for both
// one-time enrollment and the persistent certificate-authenticated runtime;
// they are not part of the final XML configuration contract yet.
func agentNATSDeviceConfigFromEnvironment(cfg Config, configPath string) (AgentNATSConfig, error) {
	config, err := agentNATSBootstrapConfigFromEnvironment()
	if err != nil {
		return AgentNATSConfig{}, err
	}
	if runtime.GOOS != "linux" {
		return AgentNATSConfig{}, errors.New("protected file-backed device NATS identity is currently supported only on Linux")
	}
	if !validNATSBootstrapDeviceID(cfg.DeviceID) || cfg.DevicePrivateKeyFile == "" || cfg.DeviceCertificateFile == "" {
		return AgentNATSConfig{}, errors.New("a valid device UUID and protected private-key/certificate paths are required")
	}
	config.DeviceID = cfg.DeviceID
	config.DevicePrivateKeyFile = cfg.DevicePrivateKeyFile
	config.DeviceCertificateFile = cfg.DeviceCertificateFile
	config.CRLFile, err = endpointDeviceServerCRLPath(configPath)
	if err != nil {
		return AgentNATSConfig{}, fmt.Errorf("resolve protected Server CRL path for Agent NATS: %w", err)
	}
	config.UseDeviceCertificate = true
	if _, err := validateAgentNATSConfig(config); err != nil {
		return AgentNATSConfig{}, fmt.Errorf("validate certificate-authenticated Agent NATS configuration: %w", err)
	}
	return config, nil
}

// agentNATSBootstrapConfigFromEnvironment loads the NATS bootstrap settings from the Agent environment.
func agentNATSBootstrapConfigFromEnvironment() (AgentNATSConfig, error) {
	url := os.Getenv("EURYPHOS_AGENT_NATS_URL")
	serverName := os.Getenv("EURYPHOS_AGENT_NATS_SERVER_NAME")
	caFile := os.Getenv("EURYPHOS_AGENT_NATS_CA_FILE")
	deploymentID := os.Getenv("EURYPHOS_AGENT_NATS_DEPLOYMENT_ID")
	rawIdentities := os.Getenv("EURYPHOS_AGENT_NATS_BROKER_IDENTITIES")
	if strings.TrimSpace(url) == "" || strings.TrimSpace(caFile) == "" ||
		strings.TrimSpace(deploymentID) == "" || strings.TrimSpace(rawIdentities) == "" {
		return AgentNATSConfig{}, errors.New("NATS enrollment requires EURYPHOS_AGENT_NATS_URL, EURYPHOS_AGENT_NATS_CA_FILE, EURYPHOS_AGENT_NATS_DEPLOYMENT_ID and EURYPHOS_AGENT_NATS_BROKER_IDENTITIES")
	}
	identities := strings.Split(rawIdentities, ",")
	for index := range identities {
		identities[index] = strings.TrimSpace(identities[index])
		if identities[index] == "" {
			return AgentNATSConfig{}, errors.New("NATS broker identity list contains an empty entry")
		}
	}
	config := AgentNATSConfig{
		URL:              url,
		ServerName:       serverName,
		CAFile:           caFile,
		DeploymentID:     deploymentID,
		BrokerIdentities: identities,
	}
	if _, err := validateAgentNATSConfig(config); err != nil {
		return AgentNATSConfig{}, fmt.Errorf("validate NATS enrollment configuration: %w", err)
	}
	return config, nil
}

// validNATSBootstrapDeviceID validates a device identifier used during NATS bootstrap.
func validNATSBootstrapDeviceID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, character := range value {
		switch index {
		case 8, 13, 18, 23:
			if character != '-' {
				return false
			}
		default:
			if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
				return false
			}
		}
	}
	return true
}

// validNATSBootstrapDeviceToken validates the one-time credential used during NATS bootstrap.
func validNATSBootstrapDeviceToken(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
			return false
		}
	}
	return true
}

// validNATSBootstrapErrorCode checks whether a Server bootstrap error code is supported.
func validNATSBootstrapErrorCode(value string) bool {
	if len(value) == 0 || len(value) > 80 {
		return false
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '_') {
			return false
		}
	}
	return true
}

// decodeNATSBootstrapEnrollmentResponse decodes and validates a NATS enrollment response.
func decodeNATSBootstrapEnrollmentResponse(payload []byte) (natsBootstrapEnrollmentResponse, error) {
	if len(payload) == 0 || len(payload) > maxAgentNATSBootstrapPayload {
		return natsBootstrapEnrollmentResponse{}, errors.New("NATS enrollment response is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var result natsBootstrapEnrollmentResponse
	if err := decoder.Decode(&result); err != nil {
		return natsBootstrapEnrollmentResponse{}, errors.New("NATS enrollment response is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return natsBootstrapEnrollmentResponse{}, errors.New("NATS enrollment response contains trailing JSON")
	}
	if result.ProtocolVersion != natsBootstrapProtocolVersion {
		return natsBootstrapEnrollmentResponse{}, errors.New("Server returned an unsupported NATS enrollment protocol version")
	}
	if result.Error != "" {
		if !validNATSBootstrapErrorCode(result.Error) {
			return natsBootstrapEnrollmentResponse{}, errors.New("Server returned an invalid NATS enrollment error code")
		}
		return natsBootstrapEnrollmentResponse{}, fmt.Errorf("NATS enrollment was rejected: %s", result.Error)
	}
	if result.Status != "approved" || !validNATSBootstrapDeviceID(result.DeviceID) ||
		!validNATSBootstrapDeviceToken(result.DeviceToken) {
		return natsBootstrapEnrollmentResponse{}, errors.New("Server returned an incomplete or invalid NATS enrollment response")
	}
	return result, nil
}

// requestNATSBootstrapEnrollment requests device identity and NATS access through bootstrap.
func requestNATSBootstrapEnrollment(
	ctx context.Context,
	config AgentNATSConfig,
	bootstrapToken string,
	hostname, osFamily, osVersion string,
) (natsBootstrapEnrollmentResponse, error) {
	if ctx == nil {
		return natsBootstrapEnrollmentResponse{}, errors.New("NATS enrollment context is required")
	}
	payload, err := json.Marshal(natsBootstrapEnrollmentRequest{
		ProtocolVersion: natsBootstrapProtocolVersion,
		Hostname: hostname,
		OSFamily: osFamily,
		OSVersion: osVersion,
	})
	if err != nil {
		return natsBootstrapEnrollmentResponse{}, fmt.Errorf("encode NATS enrollment request: %w", err)
	}
	response, err := requestAgentNATSBootstrap(ctx, config, bootstrapToken, payload)
	if err != nil {
		return natsBootstrapEnrollmentResponse{}, err
	}
	return decodeNATSBootstrapEnrollmentResponse(response)
}

// requestNATSBootstrapEnrollmentFromEnvironment runs NATS bootstrap using the configured environment.
func requestNATSBootstrapEnrollmentFromEnvironment(
	bootstrapToken, hostname, osFamily, osVersion string,
) (natsBootstrapEnrollmentResponse, error) {
	config, err := agentNATSBootstrapConfigFromEnvironment()
	if err != nil {
		return natsBootstrapEnrollmentResponse{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return requestNATSBootstrapEnrollment(ctx, config, bootstrapToken, hostname, osFamily, osVersion)
}
