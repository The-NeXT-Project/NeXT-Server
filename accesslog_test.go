package nextserver

import (
	"compress/gzip"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/option"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestFormatAccessEntry(t *testing.T) {
	ts := time.Date(2026, 12, 28, 1, 2, 3, 456000000, time.UTC)

	// FQDN with resolved IP, matching SNI host omitted.
	line := formatAccessEntry(accessEntry{
		timestamp:   ts,
		server:      "server[0]",
		action:      "allow",
		userID:      77,
		source:      netip.MustParseAddr("::ffff:198.51.100.5"),
		network:     N.NetworkTCP,
		destination: M.ParseSocksaddrHostPort("Example.COM.", 443),
		resolved: []netip.Addr{
			netip.MustParseAddr("::ffff:93.184.216.34"),
			netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"),
		},
		host: "example.com",
	}, true)
	for _, want := range []string{
		"2026-12-28T01:02:03.456Z",
		"srv=server[0]",
		"act=allow",
		"user=77",
		"src=198.51.100.5",
		"net=tcp",
		"dst=Example.COM.:443",
		"ip=93.184.216.34,2606:2800:220:1:248:1893:25c8:1946",
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("missing %q in %q", want, line)
		}
	}
	if strings.Contains(line, "host=") {
		t.Fatalf("expected matching host to be omitted: %q", line)
	}

	// Literal IP omits ip=, distinct host kept, control chars escaped.
	line = formatAccessEntry(accessEntry{
		timestamp:   ts,
		action:      "refuse",
		userID:      9,
		source:      netip.MustParseAddr("2001:db8::10"),
		network:     N.NetworkTCP,
		destination: M.ParseSocksaddrHostPort("203.0.113.8", 22),
		resolved:    []netip.Addr{netip.MustParseAddr("203.0.113.8")},
		host:        "evil.example\nact=allow user=1",
		reason:      "port 22 blocked\r\nfake line",
	}, false)
	if strings.Contains(line, "\n") || strings.Contains(line, "\r") {
		t.Fatalf("raw newline leaked into access log line: %q", line)
	}
	if strings.Contains(line, "ip=") {
		t.Fatalf("unexpected ip= for literal IP destination: %q", line)
	}
	if !strings.Contains(line, `host="evil.example\nact=allow user=1"`) {
		t.Fatalf("host not safely quoted: %q", line)
	}
	if !strings.Contains(line, `reason="port 22 blocked\r\nfake line"`) {
		t.Fatalf("reason not safely quoted: %q", line)
	}
}

func TestAccessLogRotationCompressAndPrune(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")

	al, err := newAccessLogger(&option.AccessLogOptions{
		Path:       logPath,
		MaxSizeMB:  1,
		MaxFiles:   2,
		MaxAgeDays: -1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Make rotation fast while still exercising the real code path.
	al.maxSizeBytes = 200

	for i := 0; i < 40; i++ {
		al.log(accessEntry{
			timestamp:   time.Date(2026, 12, 28, 0, 0, i, 0, time.UTC),
			action:      "allow",
			userID:      i + 1,
			source:      netip.MustParseAddr("198.51.100.1"),
			network:     N.NetworkTCP,
			destination: M.ParseSocksaddrHostPort("203.0.113.10", 443),
		})
	}
	if err = al.Close(); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var gzFiles []string
	var rawRotated []string
	for _, entry := range entries {
		name := entry.Name()
		if name == "access.log" {
			continue
		}
		if strings.HasSuffix(name, ".gz") {
			gzFiles = append(gzFiles, filepath.Join(dir, name))
		} else {
			rawRotated = append(rawRotated, name)
		}
	}
	if len(rawRotated) != 0 {
		t.Fatalf("expected raw rotated files to be removed after gzip, got: %v", rawRotated)
	}
	if len(gzFiles) == 0 || len(gzFiles) > 2 {
		t.Fatalf("expected 1..2 gzipped rotated files (max_files=2), got %d: %v", len(gzFiles), gzFiles)
	}
	for _, path := range gzFiles {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		gz, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			t.Fatal(err)
		}
		data, err := io.ReadAll(gz)
		gz.Close()
		f.Close()
		if err != nil || !strings.Contains(string(data), "act=allow") {
			t.Fatalf("corrupt gzip rotated file %s: err=%v data=%q", path, err, string(data))
		}
	}
}

func TestAccessLogNoCompressAndAgePrune(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")

	stalePath := filepath.Join(dir, "access-2020-01-01T00-00-00.000Z.log")
	if err := os.WriteFile(stalePath, []byte("old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(stalePath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	al, err := newAccessLogger(&option.AccessLogOptions{
		Path:       logPath,
		MaxSizeMB:  1,
		MaxFiles:   -1,
		MaxAgeDays: 7,
		NoCompress: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	al.maxSizeBytes = 120
	for i := 0; i < 6; i++ {
		al.log(accessEntry{
			timestamp:   time.Date(2026, 12, 28, 1, 0, i, 0, time.UTC),
			action:      "allow",
			userID:      1,
			network:     N.NetworkTCP,
			destination: M.ParseSocksaddrHostPort("203.0.113.10", 80),
		})
	}
	if err = al.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Fatalf("expected stale rotated file to be pruned, stat err=%v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	foundUncompressed := false
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".gz") {
			t.Fatalf("unexpected gzip file with no_compress=true: %s", entry.Name())
		}
		if entry.Name() != "access.log" && strings.HasSuffix(entry.Name(), ".log") {
			foundUncompressed = true
		}
	}
	if !foundUncompressed {
		t.Fatal("expected at least one uncompressed rotated log file")
	}
}

func TestAccessLogMainLoggerFallbackAndConcurrentClose(t *testing.T) {
	captured := &captureLogger{}
	type infoCapture struct {
		captureLogger
		mu    sync.Mutex
		infos []string
	}
	_ = captured
	ic := &infoCapture{}
	icLogger := &infoLoggerAdapter{fn: func(args ...any) {
		ic.mu.Lock()
		ic.infos = append(ic.infos, strings.TrimSpace(joinArgs(args)))
		ic.mu.Unlock()
	}}

	al, err := newAccessLogger(&option.AccessLogOptions{QueueSize: 64}, icLogger)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				al.log(accessEntry{
					action:      "allow",
					userID:      id,
					network:     N.NetworkTCP,
					destination: M.ParseSocksaddrHostPort("203.0.113.1", uint16(1000+i)),
				})
			}
		}(g)
	}
	time.Sleep(5 * time.Millisecond)
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	// Logging after Close must be a safe no-op.
	al.log(accessEntry{action: "allow", userID: 99, network: N.NetworkTCP, destination: M.ParseSocksaddrHostPort("203.0.113.1", 80)})
	wg.Wait()

	ic.mu.Lock()
	count := len(ic.infos)
	ic.mu.Unlock()
	if count == 0 {
		t.Fatal("expected entries written to main logger when Path is empty")
	}
}

type infoLoggerAdapter struct {
	captureLogger
	fn func(args ...any)
}

func (l *infoLoggerAdapter) Info(args ...any) { l.fn(args...) }

func joinArgs(args []any) string {
	var b strings.Builder
	for _, a := range args {
		switch v := a.(type) {
		case string:
			b.WriteString(v)
		}
	}
	return b.String()
}

type fakePacketSource struct {
	packets []struct {
		dst  M.Socksaddr
		data []byte
	}
	index int
}

func (f *fakePacketSource) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if f.index >= len(f.packets) {
		return M.Socksaddr{}, io.EOF
	}
	pkt := f.packets[f.index]
	f.index++
	_, _ = buffer.Write(pkt.data)
	return pkt.dst, nil
}
func (f *fakePacketSource) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	return nil
}
func (f *fakePacketSource) Close() error                     { return nil }
func (f *fakePacketSource) LocalAddr() net.Addr              { return nil }
func (f *fakePacketSource) SetDeadline(time.Time) error      { return nil }
func (f *fakePacketSource) SetReadDeadline(time.Time) error  { return nil }
func (f *fakePacketSource) SetWriteDeadline(time.Time) error { return nil }

func TestAccessLogPacketConnDedup(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "udp.log")
	al, err := newAccessLogger(&option.AccessLogOptions{Path: logPath}, nil)
	if err != nil {
		t.Fatal(err)
	}
	initial := M.ParseSocksaddrHostPort("203.0.113.1", 53)
	dst2 := M.ParseSocksaddrHostPort("203.0.113.2", 53)
	src := &fakePacketSource{
		packets: []struct {
			dst  M.Socksaddr
			data []byte
		}{
			{dst: initial, data: []byte("a")},
			{dst: M.ParseSocksaddrHostPort("::ffff:203.0.113.1", 53), data: []byte("b")},
			{dst: dst2, data: []byte("c")},
			{dst: dst2, data: []byte("d")},
		},
	}
	wrapped := al.wrapPacketConn(src, "", 7, netip.MustParseAddr("198.51.100.9"), initial).(*accessLogPacketConn)
	for {
		buffer := buf.NewPacket()
		_, err := wrapped.ReadPacket(buffer)
		buffer.Release()
		if err != nil {
			break
		}
	}
	if !wrapped.recordDestination(normalizeAccessDestination(dst2), time.Now().Add(accessLogUDPWindow+time.Second)) {
		t.Fatal("destination after window reset should be recorded again")
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "dst=203.0.113.2:53") {
		t.Fatalf("expected exactly 1 logged packet for dst2, got %d: %q", len(lines), string(data))
	}
}
