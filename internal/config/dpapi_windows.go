//go:build windows

package config

import (
	"encoding/base64"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	dpapiPrefix             = "dpapi:"
	cryptProtectUIForbidden = 0x01
)

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")

	kernel32DPAPI = syscall.NewLazyDLL("kernel32.dll")
	procLocalFree = kernel32DPAPI.NewProc("LocalFree")
)

type cryptDataBlob struct {
	cbData uint32
	pbData *byte
}

// ProtectSecret encrypts a non-empty plaintext secret using Windows DPAPI (current-user scope, no UI prompt).
// Every non-empty input is treated as literal plaintext (including passwords starting with "dpapi:")
// so arbitrary literal credentials always encrypt and round-trip cleanly.
func ProtectSecret(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	inBytes := []byte(plaintext)
	inBlob := cryptDataBlob{
		cbData: uint32(len(inBytes)),
		pbData: &inBytes[0],
	}
	var outBlob cryptDataBlob
	r1, _, callErr := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(inBytes)
	if r1 == 0 {
		return "", fmt.Errorf("CryptProtectData failed: %w", callErr)
	}
	defer func() {
		if outBlob.pbData != nil {
			buf := unsafe.Slice(outBlob.pbData, outBlob.cbData)
			clear(buf)
			_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
		}
	}()
	cipherBytes := make([]byte, outBlob.cbData)
	if outBlob.cbData > 0 && outBlob.pbData != nil {
		copy(cipherBytes, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	}
	return dpapiPrefix + base64.StdEncoding.EncodeToString(cipherBytes), nil
}

// UnprotectSecret decrypts a DPAPI-protected string (prefixed with "dpapi:").
// Plaintext legacy values without the prefix are returned as-is with legacyPlain=true.
func UnprotectSecret(stored string) (plaintext string, legacyPlain bool, err error) {
	if stored == "" {
		return "", false, nil
	}
	if !strings.HasPrefix(stored, dpapiPrefix) {
		return stored, true, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, dpapiPrefix))
	if err != nil {
		return "", false, fmt.Errorf("decode DPAPI secret: %w", err)
	}
	if len(raw) == 0 {
		return "", false, fmt.Errorf("empty DPAPI secret payload")
	}
	inBlob := cryptDataBlob{
		cbData: uint32(len(raw)),
		pbData: &raw[0],
	}
	var outBlob cryptDataBlob
	r1, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(raw)
	if r1 == 0 {
		return "", false, fmt.Errorf("CryptUnprotectData failed (credential may belong to another Windows user): %w", callErr)
	}
	defer func() {
		if outBlob.pbData != nil {
			buf := unsafe.Slice(outBlob.pbData, outBlob.cbData)
			clear(buf)
			_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
		}
	}()
	out := make([]byte, outBlob.cbData)
	if outBlob.cbData > 0 && outBlob.pbData != nil {
		copy(out, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	}
	return string(out), false, nil
}
