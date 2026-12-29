//go:build darwin && !ios

// Package opendirectory checks and sets macOS account passwords through
// Apple's OpenDirectory framework. The framework is loaded at runtime with
// purego because release binaries are built with CGO_ENABLED=0.
package opendirectory

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/ebitengine/purego"
)

const (
	coreFoundationPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
	openDirectoryPath  = "/System/Library/Frameworks/OpenDirectory.framework/OpenDirectory"

	cfStringEncodingUTF8 = 0x08000100

	// Node types from CFOpenDirectoryConstants.h.
	nodeTypeAuthentication = 0x2201 // the search path: local and directory accounts
	nodeTypeLocalNodes     = 0x2200 // accounts stored on this Mac

	recordTypeUsers = "dsRecTypeStandard:Users"
)

var (
	cfStringCreateWithCString func(alloc uintptr, s string, encoding uint32) uintptr
	cfErrorGetCode            func(err uintptr) int
	cfRelease                 func(ref uintptr)

	odNodeCreateWithNodeType func(alloc, session uintptr, nodeType uint32, err *uintptr) uintptr
	odNodeCopyRecord         func(node, recordType, name, attributes uintptr, err *uintptr) uintptr
	odRecordVerifyPassword   func(record, password uintptr, err *uintptr) bool
	odRecordChangePassword   func(record, oldPassword, newPassword uintptr, err *uintptr) bool
)

var load = sync.OnceValue(func() (err error) {
	// RegisterLibFunc panics when a symbol is missing.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("load OpenDirectory: %v", r)
		}
	}()
	cf, err := purego.Dlopen(coreFoundationPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return fmt.Errorf("load CoreFoundation: %w", err)
	}
	od, err := purego.Dlopen(openDirectoryPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return fmt.Errorf("load OpenDirectory: %w", err)
	}
	purego.RegisterLibFunc(&cfStringCreateWithCString, cf, "CFStringCreateWithCString")
	purego.RegisterLibFunc(&cfErrorGetCode, cf, "CFErrorGetCode")
	purego.RegisterLibFunc(&cfRelease, cf, "CFRelease")
	purego.RegisterLibFunc(&odNodeCreateWithNodeType, od, "ODNodeCreateWithNodeType")
	purego.RegisterLibFunc(&odNodeCopyRecord, od, "ODNodeCopyRecord")
	purego.RegisterLibFunc(&odRecordVerifyPassword, od, "ODRecordVerifyPassword")
	purego.RegisterLibFunc(&odRecordChangePassword, od, "ODRecordChangePassword")
	return nil
})

// VerifyPassword checks a local or directory account's password. Account
// policies such as lockout after failed attempts apply.
func VerifyPassword(username, password string) error {
	return withRecord(nodeTypeAuthentication, username, password, func(record, pw uintptr) error {
		var cfErr uintptr
		if !odRecordVerifyPassword(record, pw, &cfErr) {
			return takeError("verify password", cfErr)
		}
		return nil
	})
}

// SetPassword sets a local account's password without needing the old one.
// The caller must be root.
func SetPassword(username, password string) error {
	return withRecord(nodeTypeLocalNodes, username, password, func(record, pw uintptr) error {
		var cfErr uintptr
		if !odRecordChangePassword(record, 0, pw, &cfErr) {
			return takeError("set password", cfErr)
		}
		return nil
	})
}

// withRecord looks up username on the given node and calls fn with its record
// and the password as a CFString.
func withRecord(nodeType uint32, username, password string, fn func(record, password uintptr) error) error {
	// An empty password would match an account that has a blank one. A NUL
	// would silently cut the C string short.
	if username == "" || password == "" {
		return errors.New("username and password are required")
	}
	for _, s := range []string{username, password} {
		if strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
			return errors.New("username or password contains invalid characters")
		}
	}
	if err := load(); err != nil {
		return err
	}

	var refs []uintptr
	defer func() {
		for _, ref := range refs {
			cfRelease(ref)
		}
	}()
	cfString := func(s string) uintptr {
		ref := cfStringCreateWithCString(0, s, cfStringEncodingUTF8)
		if ref != 0 {
			refs = append(refs, ref)
		}
		return ref
	}
	users, name, pw := cfString(recordTypeUsers), cfString(username), cfString(password)
	if users == 0 || name == 0 || pw == 0 {
		return errors.New("create CFString failed")
	}

	var cfErr uintptr
	node := odNodeCreateWithNodeType(0, 0, nodeType, &cfErr)
	if node == 0 {
		return takeError("open directory node", cfErr)
	}
	refs = append(refs, node)

	cfErr = 0
	record := odNodeCopyRecord(node, users, name, 0, &cfErr)
	if record == 0 {
		return takeError("find user record", cfErr)
	}
	refs = append(refs, record)

	return fn(record, pw)
}

// takeError turns a CFErrorRef into a Go error and releases it.
func takeError(op string, cfErr uintptr) error {
	if cfErr == 0 {
		return fmt.Errorf("%s failed", op)
	}
	defer cfRelease(cfErr)
	return fmt.Errorf("%s failed (OpenDirectory error %d)", op, cfErrorGetCode(cfErr))
}
