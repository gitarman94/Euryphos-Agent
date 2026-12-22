//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

func validateBrokerCAFilePermissions(file *os.File, _ os.FileInfo) error {
	// Inspect the opened object, not its path, so a rename cannot substitute a
	// different descriptor between the identity check and the certificate read.
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect dedicated NATS broker CA security descriptor: %w", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("identify dedicated NATS broker CA reader: %w", err)
	}
	return validateBrokerCASecurityDescriptor(sd, user.User.Sid)
}

func validateBrokerCASecurityDescriptor(sd *windows.SECURITY_DESCRIPTOR, identity *windows.SID) error {
	if sd == nil || !sd.IsValid() || identity == nil || !identity.IsValid() {
		return errors.New("dedicated NATS broker CA security descriptor or reader identity is invalid")
	}
	// ACE SID pointers refer into sd's Go-owned backing allocation.
	defer runtime.KeepAlive(sd)
	trusted := func(sid *windows.SID) bool {
		return sid != nil && sid.IsValid() && (windows.EqualSid(sid, identity) ||
			sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	}
	owner, _, err := sd.Owner()
	if err != nil || !trusted(owner) {
		return errors.New("dedicated NATS broker CA bundle has an untrusted owner")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("dedicated NATS broker CA bundle requires a non-null DACL")
	}
	const mutation = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
		windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.MAXIMUM_ALLOWED
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return errors.New("dedicated NATS broker CA DACL cannot be inspected")
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			// A denial cannot grant mutation. Do not use deny ordering or group
			// membership to excuse any untrusted allow entry below.
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if ace.Header.AceSize < uint16(unsafe.Offsetof(ace.SidStart))+8 {
				return errors.New("dedicated NATS broker CA DACL contains a malformed allow entry")
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.IsValid() || uint32(sid.Len())+uint32(unsafe.Offsetof(ace.SidStart)) > uint32(ace.Header.AceSize) {
				return errors.New("dedicated NATS broker CA DACL contains an invalid SID")
			}
			if uint32(ace.Mask)&mutation != 0 && !trusted(sid) {
				return errors.New("dedicated NATS broker CA bundle grants untrusted write or control access")
			}
		default:
			// Object-specific/conditional ACEs require additional semantics;
			// reject rather than accidentally treating them as read-only.
			return errors.New("dedicated NATS broker CA DACL contains an unsupported ACE type")
		}
	}
	return nil
}
