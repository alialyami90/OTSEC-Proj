//go:build linux || windows

package collector

import (
	"context"
	"net"
	"strconv"
	"testing"

	"otsec.local/otsec/contracts/asset"
)

// C2 0.11 §9 test 10, the unit leg: the socket endpointDialer returns for a
// telnet endpoint reads SO_KEEPALIVE 0 (§4, §6.3). An ssh endpoint keeps Go's
// default, keep-alive on, so the setting is the telnet transport's alone.
func TestEndpointDialerTelnetKeepAliveOff(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for _, c := range []struct {
		transport asset.Transport
		want      bool
	}{
		{asset.Telnet, false},
		{asset.SSH, true},
	} {
		ep := asset.Endpoint{ID: pipeEndpoint, Host: "127.0.0.1", Port: port, Transport: c.transport}
		conn, err := endpointDialer(ep)(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatalf("%s: %v", c.transport, err)
		}
		rc, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var on bool
		var kerr error
		if err := rc.Control(func(fd uintptr) { on, kerr = keepAliveOn(fd) }); err != nil || kerr != nil {
			t.Fatal(err, kerr)
		}
		conn.Close()
		if on != c.want {
			t.Errorf("%s endpoint: SO_KEEPALIVE on = %v, want %v", c.transport, on, c.want)
		}
	}
}
