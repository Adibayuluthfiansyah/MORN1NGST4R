package posix

import (
	"context"
	"net"
	"syscall"
	"time"
)

// DialChecked runs check on the socket's actual destination before connect.
func DialChecked(ctx context.Context, network, address string, timeout time.Duration, check func(context.Context, string) error) (net.Conn, error) {
	dialer := net.Dialer{
		Timeout: timeout,
		ControlContext: func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			return check(ctx, address)
		},
	}
	return dialer.DialContext(ctx, network, address)
}
