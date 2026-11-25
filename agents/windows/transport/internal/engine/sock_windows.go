//go:build windows

package engine

import (
	"syscall"
)

// soExclusiveAddrUse is Winsock's SO_EXCLUSIVEADDRUSE. Go's syscall package
// does not define it, and it is documented in winsock2.h as
// ((int)(~SO_REUSEADDR)), i.e. a negative option value. Setting it before bind
// refuses to share the port with any other socket, unlike SO_REUSEADDR which
// permits a hostile takeover on Windows. It is applied to every listener this
// engine creates; a failure is fatal for that socket rather than ignored.
const soExclusiveAddrUse = ^syscall.SO_REUSEADDR

// exclusiveControl returns the Control hook applied to all sockets.
func exclusiveControl() rawControl {
	return func(network, address string, c syscall.RawConn) error {
		var setErr error
		if err := c.Control(func(fd uintptr) {
			setErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, soExclusiveAddrUse, 1)
		}); err != nil {
			return err
		}
		return setErr
	}
}

// denyRemoteControl is reserved for the IPC side; the transport itself never
// creates a named pipe, so it currently returns the same exclusive hook.
func listenControl() rawControl { return exclusiveControl() }
