package limit

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

type closeWriteConn struct {
	net.Conn
	closeWriteCalled bool
}

func (c *closeWriteConn) CloseWrite() error {
	c.closeWriteCalled = true
	return nil
}

func TestLimitedConnInterfacesAndHalfClose(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	cw := &closeWriteConn{Conn: a}
	limiter := New(128 * 1024)
	limiter.SetLimit(256 * 1024)
	conn := limiter.Conn(context.Background(), cw)

	// Must not be replaceable so copy loops cannot bypass throttling.
	if N.UnwrapReader(conn) != conn {
		t.Fatal("limitedConn reader was unwrapped")
	}
	if N.UnwrapWriter(conn) != conn {
		t.Fatal("limitedConn writer was unwrapped")
	}

	// ExtendedConn ReadBuffer / WriteBuffer work directly without wrapper fallback.
	ext, ok := conn.(N.ExtendedConn)
	if !ok {
		t.Fatal("limitedConn does not implement N.ExtendedConn")
	}
	want := []byte("hello-buffer")
	errCh := make(chan error, 1)
	go func() {
		_, err := b.Write(want)
		errCh <- err
	}()
	readBuf := buf.NewSize(64)
	defer readBuf.Release()
	if err := ext.ReadBuffer(readBuf); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBuf.Bytes(), want) {
		t.Fatalf("got %q, want %q", readBuf.Bytes(), want)
	}

	// WriteBuffer forwards to underlying conn and enforces cancelable context.
	go func() {
		got := make([]byte, len(want))
		_, err := io.ReadFull(b, got)
		errCh <- err
	}()
	writeBuf := buf.As(want).ToOwned()
	if err := ext.WriteBuffer(writeBuf); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	// CloseWrite forwards to underlying N.WriteCloser.
	writeCloser, ok := conn.(N.WriteCloser)
	if !ok {
		t.Fatal("limitedConn does not implement N.WriteCloser")
	}
	if err := writeCloser.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if !cw.closeWriteCalled {
		t.Fatal("CloseWrite was not forwarded")
	}
}

func TestLimitedConnRespectsCanceledContext(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	// Drain b so writes only block on the token bucket.
	go io.Copy(io.Discard, b)

	ctx, cancel := context.WithCancel(context.Background())
	limiter := New(1024) // 1 KB/s, burst 64 KB
	conn := limiter.Conn(ctx, a)

	// Exhaust the initial burst.
	chunk := make([]byte, minBurst)
	if _, err := conn.Write(chunk); err != nil {
		t.Fatal(err)
	}

	cancel()
	start := time.Now()
	if _, err := conn.Write(chunk); err == nil {
		t.Fatal("write succeeded after context cancellation")
	}
	if time.Since(start) > time.Second {
		t.Fatal("write did not abort promptly on context cancellation")
	}

	// CreateReadWaiter wraps an underlying ReadWaiter if present.
	if _, created := bufio.CreateReadWaiter(conn); created {
		t.Log("wrapped underlying ReadWaiter")
	}
}
