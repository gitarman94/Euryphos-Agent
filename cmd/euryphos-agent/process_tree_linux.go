//go:build linux

package main

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
)

// runProcessTree starts the command in a dedicated process group. Force cancel
// sends SIGTERM to the whole group, waits briefly, then SIGKILLs any remaining
// descendants. The caller owns stdout/stderr configuration on cmd.
func runProcessTree(ctx context.Context, cmd *exec.Cmd) error {
	if ctx == nil || cmd == nil {
		return errors.New("process context and command are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		// The group ID is the leader PID. Signal the full process group so
		// package-manager children cannot survive cancellation of the parent.
		_ = syscall.Kill(-pid, syscall.SIGTERM)
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
			// SIGTERM reached the group; a short delay gives descendants time
			// to exit normally.
		case <-timer.C:
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
		return ctx.Err()
	}
}
