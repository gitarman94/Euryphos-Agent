//go:build !windows

package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// loadOrCreateAgentStateKey loads or securely creates the Unix Agent state encryption key.
func loadOrCreateAgentStateKey(keyPath, databasePath string) ([]byte, error) {
	info, err := os.Lstat(keyPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("agent state key must be a regular non-symlink file")
		}
		if info.Size() != 32 || info.Mode().Perm()&0077 != 0 || info.Mode().Perm()&0400 == 0 {
			return nil, errors.New("agent state key must contain 32 bytes and be owner-readable only")
		}
		data, err := os.ReadFile(keyPath)
		if err != nil { return nil, fmt.Errorf("read agent state key: %w", err) }
		if len(data) != 32 { return nil, errors.New("agent state key has an invalid length") }
		return data, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect agent state key: %w", err)
	}
	if _, err := os.Lstat(databasePath); err == nil {
		return nil, errors.New("agent state database exists but its encryption key is missing; refusing to replace the key")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect agent state database before key creation: %w", err)
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate agent state key: %w", err)
	}
	file, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil { return nil, fmt.Errorf("create agent state key without replacement: %w", err) }
	created := true
	defer func() {
		_ = file.Close()
		if created { _ = os.Remove(keyPath) }
	}()
	if err := file.Chmod(0600); err != nil { return nil, fmt.Errorf("protect agent state key: %w", err) }
	written, err := file.Write(key)
	if err != nil { return nil, fmt.Errorf("write agent state key: %w", err) }
	if written != len(key) { return nil, errors.New("agent state key write was incomplete") }
	if err := file.Sync(); err != nil { return nil, fmt.Errorf("sync agent state key: %w", err) }
	if err := file.Close(); err != nil { return nil, fmt.Errorf("close agent state key: %w", err) }
	dir, err := os.Open(filepath.Dir(keyPath))
	if err == nil { _ = dir.Sync(); _ = dir.Close() }
	created = false
	return key, nil
}
