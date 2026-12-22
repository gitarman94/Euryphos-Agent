//go:build !windows

package main

import (
	"errors"
	"os"
)

func validateBrokerCAFilePermissions(_ *os.File, info os.FileInfo) error {
	if info.Mode().Perm()&0022 != 0 {
		return errors.New("dedicated NATS broker CA bundle must not be group-writable or world-writable")
	}
	return nil
}
