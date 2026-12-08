//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRunManagedProcessKillsWindowsProcessTreeOnForceCancel(t *testing.T) {
	tempDir := t.TempDir()
	scriptPath := filepath.Join(tempDir, "spawn-child.ps1")
	childPIDPath := filepath.Join(tempDir, "child.pid")
	script := `$ErrorActionPreference = 'Stop'
$child = Start-Process -FilePath $env:ComSpec -ArgumentList @('/c', 'ping -n 90 127.0.0.1 > nul') -PassThru -WindowStyle Hidden
[System.IO.File]::WriteAllText($env:EURYPHOS_TEST_CHILD_PID_FILE, [string]$child.Id)
Wait-Process -Id $child.Id
`
	if err := os.WriteFile(scriptPath, []byte(script), 0600); err != nil {
		t.Fatalf("write process-tree test script: %v", err)
	}
	t.Setenv("EURYPHOS_TEST_CHILD_PID_FILE", childPIDPath)

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)

	type processResult struct {
		output  string
		stopped bool
		err     error
	}
	done := make(chan processResult, 1)
	go func() {
		output, stopped, err := runManagedProcess(ctx, "powershell.exe",
			"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
		done <- processResult{output: output, stopped: stopped, err: err}
	}()

	deadline := time.Now().Add(10 * time.Second)
	childPID := 0
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(childPIDPath)
		if err == nil {
			childPID, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
			if childPID > 0 {
				exists, checkErr := windowsProcessExists(childPID)
				if checkErr != nil {
					t.Fatalf("check child process before cancellation: %v", checkErr)
				}
				if exists {
					break
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if childPID <= 0 {
		t.Fatal("managed child process did not start")
	}
	exists, err := windowsProcessExists(childPID)
	if err != nil {
		t.Fatalf("verify child process before cancellation: %v", err)
	}
	if !exists {
		t.Fatalf("managed child process %d exited before Force Cancel", childPID)
	}

	cancel(errAgentForceCancelRequested)
	select {
	case result := <-done:
		if !result.stopped || result.err != nil {
			t.Fatalf("managed Windows process-tree cancellation output=%q stopped=%t err=%v",
				result.output, result.stopped, result.err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("managed Windows process tree did not terminate after Force Cancel")
	}

	stopDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(stopDeadline) {
		exists, err := windowsProcessExists(childPID)
		if err != nil {
			t.Fatalf("verify child process after cancellation: %v", err)
		}
		if !exists {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("managed child process %d remained alive after Agent-confirmed Force Cancel", childPID)
}

func windowsProcessExists(pid int) (bool, error) {
	if pid <= 0 {
		return false, fmt.Errorf("invalid process ID %d", pid)
	}
	output, err := exec.Command("tasklist.exe", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV", "/NH").CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("tasklist process lookup failed: %s (%w)", strings.TrimSpace(string(output)), err)
	}
	return strings.Contains(string(output), fmt.Sprintf(",\"%d\",", pid)), nil
}

func TestRunManagedProcessPreservesNaturalExitWhenForceCancelArrivesAfterExit(t *testing.T) {
	tempDir := t.TempDir()
	pidPath := filepath.Join(tempDir, "parent.pid")
	scriptPath := filepath.Join(tempDir, "exit.ps1")
	script := `$ErrorActionPreference = 'Stop'
[System.IO.File]::WriteAllText($env:EURYPHOS_TEST_EXIT_PID_FILE, [string]$PID)
exit 0
`
	if err := os.WriteFile(scriptPath, []byte(script), 0600); err != nil {
		t.Fatalf("write natural-exit test script: %v", err)
	}
	t.Setenv("EURYPHOS_TEST_EXIT_PID_FILE", pidPath)

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)
	type processResult struct {
		output  string
		stopped bool
		err     error
	}
	done := make(chan processResult, 1)
	go func() {
		output, stopped, err := runManagedProcess(ctx, "powershell.exe",
			"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
		done <- processResult{output: output, stopped: stopped, err: err}
	}()

	deadline := time.Now().Add(10 * time.Second)
	parentPID := 0
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(pidPath)
		if err == nil {
			parentPID, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
			if parentPID > 0 {
				exists, checkErr := windowsProcessExists(parentPID)
				if checkErr != nil {
					t.Fatalf("check process after natural exit: %v", checkErr)
				}
				if !exists {
					break
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if parentPID <= 0 {
		t.Fatal("managed PowerShell process did not write its PID")
	}
	exists, err := windowsProcessExists(parentPID)
	if err != nil {
		t.Fatalf("verify natural process exit: %v", err)
	}
	if exists {
		t.Fatalf("managed process %d has not exited", parentPID)
	}

	// The parent has exited and its result is waiting for the caller. A late
	// Force Cancel must not turn natural completion into a stopped outcome.
	cancel(errAgentForceCancelRequested)
	select {
	case result := <-done:
		if result.stopped || result.err != nil {
			t.Fatalf("natural completion was misreported as Force Cancel: output=%q stopped=%t err=%v",
				result.output, result.stopped, result.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("managed process completion was not returned after its natural exit")
	}
}
