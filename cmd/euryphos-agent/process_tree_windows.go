//go:build windows

package main

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"time"
)

// runProcessTree uses taskkill /T to terminate the launched process and its
// descendant tree. The Agent is expected to run with the privileges needed
// to stop its own managed command tree.
func runProcessTree(ctx context.Context, cmd *exec.Cmd) error {
	if ctx == nil || cmd == nil {
		return errors.New("process context and command are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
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
		// Prefer the Windows tree-aware termination command. Use a bounded
		// independent context because the job context is already cancelled.
		killCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		kill := exec.CommandContext(killCtx, "taskkill.exe", "/PID", strconv.Itoa(pid), "/T", "/F")
		_ = kill.Run()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		return ctx.Err()
	}
}
