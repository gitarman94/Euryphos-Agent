//go:build windows

package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// loadOrCreateAgentStateKey loads or securely creates the Windows Agent state encryption key.
func loadOrCreateAgentStateKey(keyPath, databasePath string) ([]byte, error) {
	info, err := os.Lstat(keyPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 64*1024 {
			return nil, errors.New("DPAPI-protected agent state key file is malformed")
		}
		protected, err := os.ReadFile(keyPath)
		if err != nil { return nil, fmt.Errorf("read protected agent state key: %w", err) }
		key, err := unprotectAgentStateKey(protected)
		if err != nil { return nil, fmt.Errorf("unprotect agent state key with current Windows service identity: %w", err) }
		if len(key) != 32 { return nil, errors.New("unprotected agent state key has an invalid length") }
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect protected agent state key: %w", err)
	}
	if _, err := os.Lstat(databasePath); err == nil {
		return nil, errors.New("agent state database exists but its DPAPI key is missing; refusing to replace the key")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect agent state database before key creation: %w", err)
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate agent state key: %w", err)
	}
	protected, err := protectAgentStateKey(key)
	if err != nil { return nil, err }
	file, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil { return nil, fmt.Errorf("create DPAPI-protected agent state key without replacement: %w", err) }
	created := true
	defer func() {
		_ = file.Close()
		if created { _ = os.Remove(keyPath) }
	}()
	written, err := file.Write(protected)
	if err != nil { return nil, fmt.Errorf("write DPAPI-protected agent state key: %w", err) }
	if written != len(protected) { return nil, errors.New("protected agent state key write was incomplete") }
	if err := file.Sync(); err != nil { return nil, fmt.Errorf("sync protected agent state key: %w", err) }
	if err := file.Close(); err != nil { return nil, fmt.Errorf("close protected agent state key: %w", err) }
	created = false
	return key, nil
}

// protectAgentStateKey protects the Agent state key using Windows machine-bound encryption.
func protectAgentStateKey(key []byte) ([]byte, error) {
	if len(key) != 32 { return nil, errors.New("agent state key must be 32 bytes") }
	input := windows.DataBlob{Size: uint32(len(key)), Data: &key[0]}
	var output windows.DataBlob
	if err := windows.CryptProtectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output); err != nil {
		return nil, fmt.Errorf("protect agent state key with Windows DPAPI: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	return append([]byte(nil), unsafe.Slice(output.Data, output.Size)...), nil
}

// unprotectAgentStateKey unprotects the Agent state key for the local Agent service.
func unprotectAgentStateKey(protected []byte) ([]byte, error) {
	if len(protected) == 0 { return nil, errors.New("protected agent state key is empty") }
	input := windows.DataBlob{Size: uint32(len(protected)), Data: &protected[0]}
	var output windows.DataBlob
	if err := windows.CryptUnprotectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output); err != nil {
		return nil, fmt.Errorf("unprotect agent state key with Windows DPAPI: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	return append([]byte(nil), unsafe.Slice(output.Data, output.Size)...), nil
}
