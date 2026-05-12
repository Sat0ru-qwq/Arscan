package main

import (
	"bytes"
	"io"
	"syscall"
	"unsafe"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

// ptrToString converts a *uint16 C-style string to a Go string.
func ptrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	return syscall.UTF16ToString((*[1 << 29]uint16)(unsafe.Pointer(p))[:])
}

// decodeACP converts command output from the system ANSI code page to UTF-8.
func decodeACP(raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	cp := getACP()
	switch cp {
	case 936: // GBK (Chinese Simplified)
		reader := transform.NewReader(bytes.NewReader(raw), simplifiedchinese.GBK.NewDecoder())
		out, err := io.ReadAll(reader)
		if err == nil {
			return out
		}
		// fallback to raw
	}
	return raw
}

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	procGetACP  = modKernel32.NewProc("GetACP")
)

// getACP returns the system ANSI code page (e.g. 936 for GBK, 1252 for Latin-1).
func getACP() uint32 {
	ret, _, _ := procGetACP.Call()
	return uint32(ret)
}
