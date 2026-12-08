//go:build !unix

package smtpd

import "syscall"

// smallRecvControl is not set where SO_RCVBUF cannot be set through
// syscall; the receive buffer is then only made small after Dial.
var smallRecvControl func(network, address string, c syscall.RawConn) error
