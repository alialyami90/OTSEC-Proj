//go:build linux

package collector

import "golang.org/x/sys/unix"

// keepAliveOn reads SO_KEEPALIVE.
func keepAliveOn(fd uintptr) (bool, error) {
	v, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE)
	return v != 0, err
}
