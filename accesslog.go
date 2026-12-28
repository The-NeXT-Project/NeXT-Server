package nextserver

import (
	"bufio"
	"compress/gzip"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/The-NeXT-Project/NeXT-Server/constant"
	"github.com/The-NeXT-Project/NeXT-Server/option"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	accessLogTimeFormat     = "2006-01-02T15:04:05.000Z"
	accessLogRotateFormat   = "2006-01-02T15-04-05.000Z"
	accessLogMaxResolvedIPs = 8
	accessLogUDPWindow      = time.Minute
	accessLogUDPMaxKeys     = 1024
)

type accessEntry struct {
	timestamp   time.Time
	server      string
	action      string
	userID      int
	source      netip.Addr
	network     string
	destination M.Socksaddr
	resolved    []netip.Addr
	host        string
	reason      string
}

// accessLogger writes structured connection access records asynchronously to
// a self-rotating file or, when Path is empty, to the main logger.
type accessLogger struct {
	logger       log.ContextLogger
	path         string
	maxSizeBytes int64
	maxFiles     int
	maxAge       time.Duration
	noCompress   bool

	ch        chan accessEntry
	mu        sync.RWMutex
	closed    bool
	closeOnce sync.Once
	dropped   atomic.Int64

	writerWG sync.WaitGroup
	bgWG     sync.WaitGroup
	rotateMu sync.Mutex

	file    *os.File
	writer  *bufio.Writer
	written int64
}

func newAccessLogger(options *option.AccessLogOptions, logger log.ContextLogger) (*accessLogger, error) {
	if options == nil || options.Disabled {
		return nil, nil
	}
	if options.QueueSize < 0 {
		return nil, E.New("access_log.queue_size must not be negative")
	}
	maxSizeMB := options.MaxSizeMB
	if maxSizeMB == 0 {
		maxSizeMB = constant.DefaultAccessLogMaxSizeMB
	} else if maxSizeMB < 0 {
		maxSizeMB = 0
	}
	maxFiles := options.MaxFiles
	if maxFiles == 0 {
		maxFiles = constant.DefaultAccessLogMaxFiles
	} else if maxFiles < 0 {
		maxFiles = 0
	}
	maxAgeDays := options.MaxAgeDays
	if maxAgeDays == 0 {
		maxAgeDays = constant.DefaultAccessLogMaxAgeDays
	} else if maxAgeDays < 0 {
		maxAgeDays = 0
	}
	queueSize := options.QueueSize
	if queueSize == 0 {
		queueSize = constant.DefaultAccessLogQueueSize
	}

	al := &accessLogger{
		logger:       logger,
		path:         options.Path,
		maxSizeBytes: int64(maxSizeMB) << 20,
		maxFiles:     maxFiles,
		maxAge:       time.Duration(maxAgeDays) * 24 * time.Hour,
		noCompress:   options.NoCompress,
		ch:           make(chan accessEntry, queueSize),
	}
	if al.path != "" {
		if err := al.openFile(); err != nil {
			return nil, err
		}
	}
	al.writerWG.Add(1)
	go al.run()
	return al, nil
}

func (l *accessLogger) openFile() error {
	dir := filepath.Dir(l.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return E.Cause(err, "create access log directory")
		}
	}
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return E.Cause(err, "open access log")
	}
	var size int64
	if info, statErr := file.Stat(); statErr == nil {
		size = info.Size()
	}
	l.file = file
	l.writer = bufio.NewWriterSize(file, 32<<10)
	l.written = size
	return nil
}

func (l *accessLogger) log(entry accessEntry) {
	if l == nil {
		return
	}
	if entry.timestamp.IsZero() {
		entry.timestamp = time.Now().UTC()
	}
	l.mu.RLock()
	if !l.closed {
		select {
		case l.ch <- entry:
		default:
			l.dropped.Add(1)
		}
	}
	l.mu.RUnlock()
}

func (l *accessLogger) Close() error {
	if l == nil {
		return nil
	}
	var closeErr error
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		close(l.ch)
		l.mu.Unlock()

		l.writerWG.Wait()
		l.bgWG.Wait()

		if l.writer != nil {
			if err := l.writer.Flush(); err != nil {
				closeErr = E.Errors(closeErr, err)
			}
		}
		if l.file != nil {
			if err := l.file.Close(); err != nil {
				closeErr = E.Errors(closeErr, err)
			}
			l.file = nil
			l.writer = nil
		}
	})
	return closeErr
}

func (l *accessLogger) run() {
	defer l.writerWG.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case entry, ok := <-l.ch:
			if !ok {
				l.flush()
				l.reportDropped()
				return
			}
			l.writeEntry(entry)
		case <-ticker.C:
			l.flush()
			l.reportDropped()
		}
	}
}

func (l *accessLogger) reportDropped() {
	if n := l.dropped.Swap(0); n > 0 && l.logger != nil {
		l.logger.Warn("access log dropped ", n, " entries")
	}
}

func (l *accessLogger) flush() {
	if l.writer == nil {
		return
	}
	if err := l.writer.Flush(); err != nil && l.logger != nil {
		l.logger.Warn("flush access log: ", err)
	}
}

func (l *accessLogger) writeEntry(entry accessEntry) {
	if l.path == "" {
		if l.logger != nil {
			l.logger.Info("access ", formatAccessEntry(entry, false))
		}
		return
	}
	if l.writer == nil {
		return
	}
	line := formatAccessEntry(entry, true) + "\n"
	n, err := l.writer.WriteString(line)
	if err != nil {
		if l.logger != nil {
			l.logger.Warn("write access log: ", err)
		}
		return
	}
	l.written += int64(n)
	if l.maxSizeBytes > 0 && l.written >= l.maxSizeBytes {
		l.rotate(entry.timestamp)
	}
}

func (l *accessLogger) rotate(now time.Time) {
	if l.file == nil {
		return
	}
	if err := l.writer.Flush(); err != nil && l.logger != nil {
		l.logger.Warn("flush access log before rotate: ", err)
	}
	if err := l.file.Close(); err != nil && l.logger != nil {
		l.logger.Warn("close access log before rotate: ", err)
	}
	l.file = nil
	l.writer = nil

	rotatedPath := nextRotatedPath(l.path, now.UTC())
	if err := os.Rename(l.path, rotatedPath); err != nil {
		if l.logger != nil {
			l.logger.Warn("rotate access log: ", err)
		}
		if reopenErr := l.openFile(); reopenErr != nil && l.logger != nil {
			l.logger.Warn(reopenErr)
		}
		return
	}
	if err := l.openFile(); err != nil {
		if l.logger != nil {
			l.logger.Warn(err)
		}
		return
	}

	l.bgWG.Add(1)
	go func() {
		defer l.bgWG.Done()
		l.rotateMu.Lock()
		defer l.rotateMu.Unlock()
		if !l.noCompress {
			if err := compressAccessLog(rotatedPath); err != nil && l.logger != nil {
				l.logger.Warn("compress access log: ", err)
			}
		}
		l.pruneRotated(time.Now())
	}()
}

func splitLogName(path string) (dir, stem, ext string) {
	dir = filepath.Dir(path)
	base := filepath.Base(path)
	ext = filepath.Ext(base)
	stem = strings.TrimSuffix(base, ext)
	return dir, stem, ext
}

func nextRotatedPath(path string, now time.Time) string {
	dir, stem, ext := splitLogName(path)
	baseName := stem + "-" + now.UTC().Format(accessLogRotateFormat)
	candidate := filepath.Join(dir, baseName+ext)
	if !pathExists(candidate) && !pathExists(candidate+".gz") {
		return candidate
	}
	for i := 1; ; i++ {
		candidate = filepath.Join(dir, baseName+"-"+strconv.Itoa(i)+ext)
		if !pathExists(candidate) && !pathExists(candidate+".gz") {
			return candidate
		}
	}
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func compressAccessLog(rotatedPath string) error {
	src, err := os.Open(rotatedPath)
	if err != nil {
		return err
	}
	tmpPath := rotatedPath + ".gz.tmp"
	finalPath := rotatedPath + ".gz"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		src.Close()
		return err
	}
	gz := gzip.NewWriter(dst)
	_, copyErr := io.Copy(gz, src)
	closeGzErr := gz.Close()
	closeDstErr := dst.Close()
	closeSrcErr := src.Close()
	if err = E.Errors(copyErr, closeGzErr, closeDstErr, closeSrcErr); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err = os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Remove(rotatedPath)
}

func (l *accessLogger) pruneRotated(now time.Time) {
	if l.maxFiles <= 0 && l.maxAge <= 0 {
		return
	}
	dir, stem, ext := splitLogName(l.path)
	activeBase := filepath.Base(l.path)
	prefix := stem + "-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type rotatedFile struct {
		path    string
		name    string
		modTime time.Time
	}
	var rotated []rotatedFile
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == activeBase || !strings.HasPrefix(name, prefix) {
			continue
		}
		if !strings.HasSuffix(name, ext) && !strings.HasSuffix(name, ext+".gz") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		fullPath := filepath.Join(dir, name)
		if l.maxAge > 0 && now.Sub(info.ModTime()) > l.maxAge {
			_ = os.Remove(fullPath)
			continue
		}
		rotated = append(rotated, rotatedFile{
			path:    fullPath,
			name:    name,
			modTime: info.ModTime(),
		})
	}
	if l.maxFiles <= 0 || len(rotated) <= l.maxFiles {
		return
	}
	sort.Slice(rotated, func(i, j int) bool {
		return rotated[i].name > rotated[j].name
	})
	for _, old := range rotated[l.maxFiles:] {
		_ = os.Remove(old.path)
	}
}

func formatAccessEntry(entry accessEntry, withTimestamp bool) string {
	var b strings.Builder
	b.Grow(160)
	if withTimestamp {
		ts := entry.timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		b.WriteString(ts.UTC().Format(accessLogTimeFormat))
		b.WriteByte(' ')
	}
	if entry.server != "" {
		b.WriteString("srv=")
		b.WriteString(formatAccessValue(entry.server, false))
		b.WriteByte(' ')
	}
	b.WriteString("act=")
	b.WriteString(formatAccessValue(entry.action, false))
	b.WriteString(" user=")
	b.WriteString(strconv.Itoa(entry.userID))
	if entry.source.IsValid() {
		b.WriteString(" src=")
		b.WriteString(entry.source.Unmap().String())
	}
	b.WriteString(" net=")
	b.WriteString(formatAccessValue(entry.network, false))
	b.WriteString(" dst=")
	b.WriteString(formatAccessValue(entry.destination.String(), false))
	if entry.destination.IsFqdn() && len(entry.resolved) > 0 {
		b.WriteString(" ip=")
		limit := len(entry.resolved)
		if limit > accessLogMaxResolvedIPs {
			limit = accessLogMaxResolvedIPs
		}
		for i := 0; i < limit; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(entry.resolved[i].Unmap().String())
		}
	}
	if entry.host != "" {
		dstFQDN := strings.TrimSuffix(entry.destination.Fqdn, ".")
		host := strings.TrimSuffix(entry.host, ".")
		if dstFQDN == "" || !strings.EqualFold(host, dstFQDN) {
			b.WriteString(" host=")
			b.WriteString(formatAccessValue(entry.host, false))
		}
	}
	if entry.reason != "" {
		b.WriteString(" reason=")
		b.WriteString(formatAccessValue(entry.reason, true))
	}
	return b.String()
}

func formatAccessValue(s string, alwaysQuote bool) string {
	if alwaysQuote {
		return strconv.Quote(s)
	}
	for _, r := range s {
		if r == '"' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return strconv.Quote(s)
		}
	}
	return s
}

func normalizeAccessDestination(destination M.Socksaddr) M.Socksaddr {
	destination.Addr = destination.Addr.Unmap()
	if destination.Fqdn != "" {
		destination.Fqdn = strings.TrimSuffix(strings.ToLower(destination.Fqdn), ".")
	}
	return destination
}

func (l *accessLogger) wrapPacketConn(conn N.PacketConn, server string, userID int, source netip.Addr, initial M.Socksaddr) N.PacketConn {
	if l == nil {
		return conn
	}
	wrapped := &accessLogPacketConn{
		PacketConn:  conn,
		accessLog:   l,
		server:      server,
		userID:      userID,
		source:      source,
		windowStart: time.Now(),
	}
	if initial.IsValid() && (initial.IsFqdn() || !initial.Addr.IsUnspecified()) {
		wrapped.seen = map[M.Socksaddr]struct{}{
			normalizeAccessDestination(initial): {},
		}
	}
	return wrapped
}

// accessLogPacketConn logs each distinct destination reached inside a UDP
// session (deduplicated per minute) without disabling batched UDP writes.
type accessLogPacketConn struct {
	N.PacketConn
	accessLog *accessLogger
	server    string
	userID    int
	source    netip.Addr

	mu          sync.Mutex
	windowStart time.Time
	seen        map[M.Socksaddr]struct{}
}

func (c *accessLogPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return destination, err
	}
	normalized := normalizeAccessDestination(destination)
	if c.recordDestination(normalized, time.Now()) {
		c.accessLog.log(accessEntry{
			server:      c.server,
			action:      "allow",
			userID:      c.userID,
			source:      c.source,
			network:     N.NetworkUDP,
			destination: normalized,
		})
	}
	return destination, nil
}

func (c *accessLogPacketConn) recordDestination(destination M.Socksaddr, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.windowStart) >= accessLogUDPWindow || len(c.seen) >= accessLogUDPMaxKeys {
		c.windowStart = now
		c.seen = nil
	}
	if _, ok := c.seen[destination]; ok {
		return false
	}
	if c.seen == nil {
		c.seen = make(map[M.Socksaddr]struct{})
	}
	c.seen[destination] = struct{}{}
	return true
}

func (c *accessLogPacketConn) WriterReplaceable() bool {
	return true
}

func (c *accessLogPacketConn) Upstream() any {
	return c.PacketConn
}
