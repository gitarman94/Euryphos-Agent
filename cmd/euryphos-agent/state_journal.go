package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/gitarman94/euryphos-agent/internal/agentstate"
)

// agentStatePaths returns the protected local Agent state paths.
func agentStatePaths(configPath string) (string, string, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", "", errors.New("agent configuration path is required for durable state")
	}
	absolute, err := filepath.Abs(configPath)
	if err != nil {
		return "", "", fmt.Errorf("resolve agent configuration path: %w", err)
	}
	dir := filepath.Dir(absolute)
	base := strings.TrimSuffix(filepath.Base(absolute), filepath.Ext(absolute))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "", "", errors.New("agent configuration filename is invalid")
	}
	return filepath.Join(dir, base+"-state.db"), filepath.Join(dir, base+"-state.key"), nil
}

// openAgentStateJournal opens the encrypted Agent state journal.
func openAgentStateJournal(configPath string) (*agentstate.Journal, error) {
	databasePath, keyPath, err := agentStatePaths(configPath)
	if err != nil { return nil, err }
	dir := filepath.Dir(databasePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create private agent state directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil { return nil, fmt.Errorf("inspect agent state directory: %w", err) }
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("agent state directory must be a real directory, not a symlink")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("agent state directory must not be accessible by group or other users")
	}
	key, err := loadOrCreateAgentStateKey(keyPath, databasePath)
	if err != nil { return nil, err }
	if err := ensureAgentStateDatabaseFile(databasePath); err != nil {
		for i := range key { key[i] = 0 }
		return nil, err
	}
	journal, err := agentstate.Open(databasePath, key)
	for i := range key { key[i] = 0 }
	if err != nil { return nil, err }
	return journal, nil
}

// ensureAgentStateDatabaseFile creates or validates the local Agent state database file.
func ensureAgentStateDatabaseFile(path string) error {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("agent state database must be a regular non-symlink file")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return errors.New("agent state database must not be accessible by group or other users")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) { return fmt.Errorf("inspect agent state database: %w", err) }
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil { return fmt.Errorf("create protected agent state database: %w", err) }
	if err := file.Chmod(0600); err != nil { _ = file.Close(); _ = os.Remove(path); return err }
	if err := file.Sync(); err != nil { _ = file.Close(); _ = os.Remove(path); return err }
	if err := file.Close(); err != nil { _ = os.Remove(path); return err }
	return nil
}

// loadPendingJobFromJournal loads a pending job and its recovery state from the journal.
func loadPendingJobFromJournal(c *Client) error {
	if c == nil || c.journal == nil {
		return errors.New("agent state journal is not open")
	}
	var persisted PendingJob
	found, err := c.journal.GetJSON("pending_job", &persisted)
	if err != nil { return err }
	if c.cfg.PendingJob != nil {
		if found {
			legacy, marshalErr := json.Marshal(c.cfg.PendingJob)
			if marshalErr != nil { return marshalErr }
			current, marshalErr := json.Marshal(&persisted)
			if marshalErr != nil { return marshalErr }
			if !bytes.Equal(legacy, current) {
				return errors.New("legacy configuration pending job conflicts with encrypted SQLite state; refusing to choose or discard either record")
			}
		} else if err := c.journal.PutJSON("pending_job", c.cfg.PendingJob); err != nil {
			return fmt.Errorf("migrate legacy pending job into encrypted SQLite: %w", err)
		}
		legacy := c.cfg.PendingJob
		c.cfg.PendingJob = nil
		if c.configPath != "" {
			if err := saveConfig(c.configPath, c.cfg); err != nil {
				c.cfg.PendingJob = legacy
				return fmt.Errorf("remove migrated pending job from JSON configuration: %w", err)
			}
		}
		c.cfg.PendingJob = legacy
		return nil
	}
	if found { c.cfg.PendingJob = &persisted }
	return nil
}
