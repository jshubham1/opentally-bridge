//go:build windows

package config

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cryptProtectUIForbidden = 0x1
)

var (
	dpapiEntropy = []byte("opentally-bridge-dpapi-v1")

	modCrypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData    = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData  = modCrypt32.NewProc("CryptUnprotectData")
	modKernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procLocalFree           = modKernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func bytesToBlob(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{
		cbData: uint32(len(b)),
		pbData: &b[0],
	}
}

func blobToBytes(blob *dataBlob) []byte {
	if blob == nil || blob.cbData == 0 || blob.pbData == nil {
		return nil
	}
	src := unsafe.Slice(blob.pbData, blob.cbData)
	out := make([]byte, len(src))
	copy(out, src)
	return out
}

func localFree(ptr *byte) {
	if ptr != nil {
		_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(ptr)))
	}
}

// protectSecret encrypts plaintext using Windows DPAPI (CryptProtectData)
// bound to the current Windows user context with zero CGO dependencies.
func protectSecret(_ string, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("dpapi: plaintext is empty")
	}

	inBlob := bytesToBlob(plaintext)
	entropyBlob := bytesToBlob(dpapiEntropy)
	var outBlob dataBlob

	desc, err := windows.UTF16PtrFromString("OpenTallyBridgeCredentials")
	if err != nil {
		return nil, fmt.Errorf("dpapi: encode description: %w", err)
	}

	r1, _, callErr := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(inBlob)),
		uintptr(unsafe.Pointer(desc)),
		uintptr(unsafe.Pointer(entropyBlob)),
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("dpapi: CryptProtectData failed: %w", callErr)
	}
	defer localFree(outBlob.pbData)

	return blobToBytes(&outBlob), nil
}

// unprotectSecret decrypts a DPAPI blob produced by protectSecret.
func unprotectSecret(_ string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("dpapi: ciphertext is empty")
	}

	inBlob := bytesToBlob(ciphertext)
	entropyBlob := bytesToBlob(dpapiEntropy)
	var outBlob dataBlob

	r1, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(inBlob)),
		0,
		uintptr(unsafe.Pointer(entropyBlob)),
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("dpapi: CryptUnprotectData failed: %w", callErr)
	}
	defer localFree(outBlob.pbData)

	out := blobToBytes(&outBlob)
	src := unsafe.Slice(outBlob.pbData, outBlob.cbData)
	zeroBytes(src)
	return out, nil
}
