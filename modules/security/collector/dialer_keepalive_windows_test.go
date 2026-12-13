//go:build windows

package collector

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// keepAliveOn reads SO_KEEPALIVE, a DWORD boolean on Windows.
func keepAliveOn(fd uintptr) (bool, error) {
	var v uint32
	n := int32(unsafe.Sizeof(v))
	err := windows.Getsockopt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_KEEPALIVE, (*byte)(unsafe.Pointer(&v)), &n)
	return v != 0, err
}
