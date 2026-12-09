//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

// waitManagedProcessGroup waits for the managed Linux process group to exit.
func waitManagedProcessGroup(pgid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Kill(-pgid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		if err != nil && !errors.Is(err, syscall.EPERM) {
			return fmt.Errorf("inspect managed process group %d: %w", pgid, err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("managed process group %d did not fully exit", pgid)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// runManagedProcess runs a command while tracking its managed process group.
func runManagedProcess(ctx context.Context, name string, args ...string) (string, bool, error) {
	if ctx == nil {
		return "", false, errors.New("managed process requires a context")
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}

	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	output := &boundedProcessOutput{limit: 64 << 10}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		return output.String(), false, err
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		return output.String(), false, err
	case <-ctx.Done():
		// Prefer an already completed process over signaling a process-group
		// identifier that the operating system may have reused.
		select {
		case waitErr := <-done:
			return output.String(), false, waitErr
		default:
		}

		pgid := cmd.Process.Pid
		killErr := syscall.Kill(-pgid, syscall.SIGKILL)
		if killErr != nil && !errors.Is(killErr, syscall.ESRCH) {
			return output.String(), false, fmt.Errorf("terminate managed process group %d: %w", pgid, killErr)
		}

		select {
		case <-done:
			if err := waitManagedProcessGroup(pgid, 10*time.Second); err != nil {
				return output.String(), false, err
			}
			if errors.Is(context.Cause(ctx), errAgentForceCancelRequested) {
				return output.String(), true, nil
			}
			return output.String(), false, ctx.Err()
		case <-time.After(10 * time.Second):
			return output.String(), false, errors.New("managed process group did not terminate after SIGKILL")
		}
	}
}
