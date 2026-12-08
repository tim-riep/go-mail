//go:build unix

package smtpd

import "syscall"

// smallRecvControl, as the Control of a net.Dialer, asks for the
// smallest receive buffer before the connection is set up, so that the
// window announced to the peer is small from the start (task 55b,
// review 55-1 H1). Set after Dial, the receive buffer no longer shrinks
// the window already announced.
func smallRecvControl(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1)
	}); err != nil {
		return err
	}
	return serr
}
