package inbound

import (
	"context"
	"net"
	"sync/atomic"
	"time"

	boxAdapter "github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// SetHandshakeDeadline bounds reading an unauthenticated protocol header.
func SetHandshakeDeadline(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(C.TCPTimeout))
}

// ClearHandshakeDeadline clears the deadline once a connection authenticated.
func ClearHandshakeDeadline(conn interface{ SetReadDeadline(time.Time) error }) {
	_ = conn.SetReadDeadline(time.Time{})
}

// WithFirstReadDeadline applies a read deadline to the first Read (such as an
// AnyTLS auth header read) and clears it immediately after, becoming
// transparent once the first read completes.
func WithFirstReadDeadline(conn net.Conn, timeout time.Duration) net.Conn {
	return &firstReadDeadlineConn{Conn: conn, timeout: timeout}
}

type firstReadDeadlineConn struct {
	net.Conn
	timeout time.Duration
	done    atomic.Bool
}

func (c *firstReadDeadlineConn) Read(p []byte) (int, error) {
	if c.done.Load() {
		return c.Conn.Read(p)
	}
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	n, err := c.Conn.Read(p)
	_ = c.Conn.SetReadDeadline(time.Time{})
	c.done.Store(true)
	return n, err
}

func (c *firstReadDeadlineConn) Upstream() any {
	return c.Conn
}

func (c *firstReadDeadlineConn) ReaderReplaceable() bool {
	return c.done.Load()
}

func (c *firstReadDeadlineConn) WriterReplaceable() bool {
	return true
}

// StartStream serves a TCP based protocol: through transport when one is
// configured, which then owns TLS, or with a TLS handshake per connection.
func StartStream(
	l *Listener,
	logger logger.ContextLogger,
	tlsConfig tls.ServerConfig,
	transport boxAdapter.V2RayServerTransport,
	handler func(ctx context.Context, conn net.Conn, metadata boxAdapter.InboundContext, onClose N.CloseHandlerFunc),
) error {
	if tlsConfig != nil {
		err := tlsConfig.Start()
		if err != nil {
			return E.Cause(err, "start TLS")
		}
	}
	if transport == nil || common.Contains(transport.Network(), N.NetworkTCP) {
		tcpListener, err := l.ListenTCP()
		if err != nil {
			return err
		}
		if transport != nil {
			l.serve(func() error { return transport.Serve(tcpListener) }, logger)
		} else {
			l.ServeTCP(tcpListener, func(ctx context.Context, conn net.Conn, metadata boxAdapter.InboundContext) {
				if tlsConfig != nil {
					tlsConn, err := tls.ServerHandshake(ctx, conn, tlsConfig)
					if err != nil {
						N.CloseOnHandshakeFailure(conn, nil, err)
						logger.DebugContext(ctx, E.Cause(err, "process connection from ", metadata.Source, ": TLS handshake"))
						return
					}
					conn = tlsConn
				}
				handler(ctx, conn, metadata, nil)
			})
		}
	}
	if transport != nil && common.Contains(transport.Network(), N.NetworkUDP) {
		udpConn, err := l.ListenUDP()
		if err != nil {
			return err
		}
		l.serve(func() error { return transport.ServePacket(udpConn) }, logger)
	}
	return nil
}

func (l *Listener) serve(serve func() error, logger logger.ContextLogger) {
	l.serving.Add(1)
	go func() {
		defer l.serving.Done()
		err := serve()
		if err != nil && !E.IsClosed(err) {
			logger.Error("transport serve error: ", err)
		}
	}()
}

// CloseStream closes the sockets, then the transport once nothing serves it
// any more. sing-box's QUIC transport sets its listener up inside
// ServePacket, so closing it earlier races with that.
func (l *Listener) CloseStream(transport boxAdapter.V2RayServerTransport) error {
	err := l.Close()
	l.serving.Wait()
	if transport != nil {
		err = E.Errors(err, transport.Close())
	}
	return err
}
