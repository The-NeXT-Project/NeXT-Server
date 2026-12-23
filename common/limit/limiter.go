// Package limit throttles connections with a token bucket per direction.
package limit

import (
	"context"
	"math"
	"net"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/time/rate"
)

// minBurst keeps a single UDP datagram or read buffer within one bucket.
const minBurst = 64 * 1024

// Limiter is shared by every connection of one user. Upload is what the client
// sends, download what it receives; each direction gets the full rate.
type Limiter struct {
	upload   *rate.Limiter
	download *rate.Limiter
	// burst caches the bucket size so hot-path reads/writes avoid taking
	// rate.Limiter's mutex just to read Burst().
	burst atomic.Int64
}

// New returns a limiter for bytesPerSecond in each direction, which must be positive.
func New(bytesPerSecond uint64) *Limiter {
	limit, burst := bucket(bytesPerSecond)
	l := &Limiter{
		upload:   rate.NewLimiter(limit, burst),
		download: rate.NewLimiter(limit, burst),
	}
	l.burst.Store(int64(burst))
	return l
}

// SetLimit changes the rate for existing connections too.
func (l *Limiter) SetLimit(bytesPerSecond uint64) {
	limit, burst := bucket(bytesPerSecond)
	for _, limiter := range []*rate.Limiter{l.upload, l.download} {
		limiter.SetLimit(limit)
		limiter.SetBurst(burst)
	}
	l.burst.Store(int64(burst))
}

func bucket(bytesPerSecond uint64) (rate.Limit, int) {
	return rate.Limit(bytesPerSecond), int(min(max(bytesPerSecond, minBurst), math.MaxInt32))
}

// wait blocks until n bytes may pass, taking at most one burst at a time
// because WaitN refuses requests larger than the burst.
func wait(ctx context.Context, limiter *rate.Limiter, burstCache *atomic.Int64, n int) error {
	burst := int(burstCache.Load())
	if burst < 1 {
		burst = minBurst
	}
	for n > 0 {
		chunk := min(n, burst)
		err := limiter.WaitN(ctx, chunk)
		if err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

// Conn throttles conn, the client side of a proxied connection.
func (l *Limiter) Conn(ctx context.Context, conn net.Conn) net.Conn {
	return &limitedConn{ExtendedConn: bufio.NewExtendedConn(conn), ctx: ctx, limiter: l}
}

// PacketConn throttles conn, the client side of a proxied packet connection.
func (l *Limiter) PacketConn(ctx context.Context, conn N.PacketConn) N.PacketConn {
	return &limitedPacketConn{PacketConn: conn, ctx: ctx, limiter: l}
}

// limitedConn exposes its upstream for type casts such as handshake reporting,
// but is not replaceable, so copy loops cannot splice around it. It forwards
// ExtendedConn, ReadWaitCreator and WriteCloser so hot-path copies stay
// zero-copy and TCP half-close still works.
type limitedConn struct {
	N.ExtendedConn
	ctx     context.Context
	limiter *Limiter
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if burst := int(c.limiter.burst.Load()); burst > 0 && len(p) > burst {
		p = p[:burst]
	}
	n, err := c.ExtendedConn.Read(p)
	if n > 0 {
		if waitErr := wait(c.ctx, c.limiter.upload, &c.limiter.burst, n); waitErr != nil && err == nil {
			err = waitErr
		}
	}
	return n, err
}

func (c *limitedConn) ReadBuffer(buffer *buf.Buffer) error {
	err := c.ExtendedConn.ReadBuffer(buffer)
	if n := buffer.Len(); n > 0 {
		if waitErr := wait(c.ctx, c.limiter.upload, &c.limiter.burst, n); waitErr != nil && err == nil {
			err = waitErr
		}
	}
	return err
}

func (c *limitedConn) Write(p []byte) (int, error) {
	err := wait(c.ctx, c.limiter.download, &c.limiter.burst, len(p))
	if err != nil {
		return 0, err
	}
	return c.ExtendedConn.Write(p)
}

func (c *limitedConn) WriteBuffer(buffer *buf.Buffer) error {
	if err := wait(c.ctx, c.limiter.download, &c.limiter.burst, buffer.Len()); err != nil {
		buffer.Release()
		return err
	}
	return c.ExtendedConn.WriteBuffer(buffer)
}

func (c *limitedConn) CreateReadWaiter() (N.ReadWaiter, bool) {
	readWaiter, created := bufio.CreateReadWaiter(c.ExtendedConn)
	if !created {
		return nil, false
	}
	return &limitedReadWaiter{ReadWaiter: readWaiter, ctx: c.ctx, limiter: c.limiter}, true
}

func (c *limitedConn) CloseWrite() error {
	if writeCloser, isWriteCloser := N.UnwrapWriter(c.ExtendedConn).(N.WriteCloser); isWriteCloser {
		return writeCloser.CloseWrite()
	}
	return c.ExtendedConn.Close()
}

func (c *limitedConn) Upstream() any {
	return c.ExtendedConn
}

type limitedReadWaiter struct {
	N.ReadWaiter
	ctx     context.Context
	limiter *Limiter
}

func (w *limitedReadWaiter) WaitReadBuffer() (*buf.Buffer, error) {
	buffer, err := w.ReadWaiter.WaitReadBuffer()
	if err != nil {
		return nil, err
	}
	if waitErr := wait(w.ctx, w.limiter.upload, &w.limiter.burst, buffer.Len()); waitErr != nil {
		buffer.Release()
		return nil, waitErr
	}
	return buffer, nil
}

type limitedPacketConn struct {
	N.PacketConn
	ctx     context.Context
	limiter *Limiter
}

func (c *limitedPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return destination, err
	}
	return destination, wait(c.ctx, c.limiter.upload, &c.limiter.burst, buffer.Len())
}

func (c *limitedPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	err := wait(c.ctx, c.limiter.download, &c.limiter.burst, buffer.Len())
	if err != nil {
		buffer.Release()
		return err
	}
	return c.PacketConn.WritePacket(buffer, destination)
}

func (c *limitedPacketConn) Upstream() any {
	return c.PacketConn
}
