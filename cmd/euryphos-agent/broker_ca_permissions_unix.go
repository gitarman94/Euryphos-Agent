//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

func validateBrokerCAFilePermissions(_ *os.File, info os.FileInfo) error {
	if info == nil {
		return errors.New("dedicated NATS broker CA bundle metadata is unavailable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return errors.New("dedicated NATS broker CA bundle owner cannot be verified")
	}
	owner := stat.Uid
	if owner != uint32(os.Geteuid()) && owner != 0 {
		return errors.New("dedicated NATS broker CA bundle must be owned by the Agent service identity or root")
	}
	if info.Mode().Perm()&0022 != 0 {
		return errors.New("dedicated NATS broker CA bundle must not be group-writable or world-writable")
	}
	return nil
}
