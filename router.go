package nextserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"

	boxAdapter "github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const streamInspectBufferSize = 16 << 10

var _ adapter.Router = (*Server)(nil)

// RouteConnectionEx is where every proxied TCP connection lands once a node
// server has authenticated it.
func (s *Server) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata boxAdapter.InboundContext, onClose N.CloseHandlerFunc) {
	onClose = onceClose(onClose)
	user, err := s.connectionUser(ctx)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	// Capture the scope before any blocking inspection or DNS lookup so a
	// concurrent ban or user removal closes this connection too.
	scopeCtx := user.connectionContext()
	stop := context.AfterFunc(scopeCtx, func() { conn.Close() })
	closeEarly := func(err error) {
		stop()
		N.CloseOnHandshakeFailure(conn, onClose, err)
	}
	err = s.abuse.checkPre(ctx, user, N.NetworkTCP, metadata.Destination)
	if err != nil {
		closeEarly(err)
		s.logRefusal(ctx, user, err)
		s.logAccessRefuse(user, metadata, N.NetworkTCP, err)
		return
	}
	if s.auditor.enabled() || s.abuse.inspectsPayload() {
		conn, err = s.inspectStream(ctx, conn, &metadata, user)
		if err != nil {
			closeEarly(err)
			if !E.IsClosedOrCanceled(err) {
				s.logRefusal(ctx, user, err)
				s.logAccessRefuse(user, metadata, N.NetworkTCP, err)
			}
			return
		}
	}
	resolveErr := s.resolve(scopeCtx, &metadata)
	target := trackingDestination(metadata)
	if err = s.abuse.admit(ctx, user, N.NetworkTCP, target); err != nil {
		closeEarly(err)
		s.logRefusal(ctx, user, err)
		s.logAccessRefuse(user, metadata, N.NetworkTCP, err)
		return
	}
	if resolveErr != nil {
		closeEarly(resolveErr)
		s.logger.DebugContext(ctx, "[", user.id, "] ", resolveErr)
		return
	}
	err = s.checkDestination(&metadata)
	if err != nil {
		closeEarly(err)
		s.logger.DebugContext(ctx, "[", user.id, "] ", err)
		s.logAccessRefuse(user, metadata, N.NetworkTCP, err)
		return
	}
	if err = scopeCtx.Err(); err != nil {
		closeEarly(err)
		return
	}
	s.logAccessAllow(user, metadata, N.NetworkTCP)
	done := user.open(metadata.Source.Addr)
	if limiter := user.limiter.Load(); limiter != nil {
		conn = limiter.Conn(scopeCtx, conn)
	}
	conn = bufio.NewInt64CounterConn(conn, []*atomic.Int64{&user.upload}, []*atomic.Int64{&user.download})
	dialer := s.dialer
	var watch *dialWatch
	if s.abuse.watchesDials() {
		watch = s.abuse.watchDial(s.dialer)
		dialer = watch
	}
	s.connections.NewConnection(ctx, dialer, conn, metadata, func(err error) {
		if watch != nil && err != nil && !watch.connected.Load() {
			s.abuse.dialFailed(ctx, user, watch, target, err)
		}
		stop()
		done()
		onClose(err)
	})
}

func (s *Server) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata boxAdapter.InboundContext, onClose N.CloseHandlerFunc) {
	onClose = onceClose(onClose)
	user, err := s.connectionUser(ctx)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	scopeCtx := user.connectionContext()
	stop := context.AfterFunc(scopeCtx, func() { conn.Close() })
	closeEarly := func(err error) {
		stop()
		N.CloseOnHandshakeFailure(conn, onClose, err)
	}
	err = s.abuse.checkPre(ctx, user, N.NetworkUDP, metadata.Destination)
	if err != nil {
		closeEarly(err)
		s.logRefusal(ctx, user, err)
		s.logAccessRefuse(user, metadata, N.NetworkUDP, err)
		return
	}
	if s.auditor.enabled() || s.abuse.inspectsPayload() {
		conn, err = s.inspectPacket(ctx, conn, &metadata, user)
		if err != nil {
			closeEarly(err)
			if !E.IsClosedOrCanceled(err) {
				s.logRefusal(ctx, user, err)
				s.logAccessRefuse(user, metadata, N.NetworkUDP, err)
			}
			return
		}
	}
	resolveErr := s.resolve(scopeCtx, &metadata)
	target := trackingDestination(metadata)
	if err = s.abuse.admit(ctx, user, N.NetworkUDP, target); err != nil {
		closeEarly(err)
		s.logRefusal(ctx, user, err)
		s.logAccessRefuse(user, metadata, N.NetworkUDP, err)
		return
	}
	if resolveErr != nil {
		closeEarly(resolveErr)
		s.logger.DebugContext(ctx, "[", user.id, "] ", resolveErr)
		return
	}
	err = s.checkDestination(&metadata)
	if err != nil {
		closeEarly(err)
		s.logger.DebugContext(ctx, "[", user.id, "] ", err)
		s.logAccessRefuse(user, metadata, N.NetworkUDP, err)
		return
	}
	if err = scopeCtx.Err(); err != nil {
		closeEarly(err)
		return
	}
	var initialUDP M.Socksaddr
	if s.accessLog != nil && metadata.Destination.IsValid() && (metadata.Destination.IsFqdn() || !metadata.Destination.Addr.IsUnspecified()) {
		s.logAccessAllow(user, metadata, N.NetworkUDP)
		initialUDP = metadata.Destination
	}
	done := user.open(metadata.Source.Addr)
	// Innermost, so that dropped packets use up neither the speed limit nor
	// the user's traffic.
	conn = s.abuse.filterPackets(ctx, user, conn, metadata.Source.Addr)
	conn = s.accessLog.wrapPacketConn(conn, s.accessLogTag, user.id, metadata.Source.Addr, initialUDP)
	if limiter := user.limiter.Load(); limiter != nil {
		conn = limiter.PacketConn(scopeCtx, conn)
	}
	conn = bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{&user.upload}, nil, []*atomic.Int64{&user.download}, nil)
	s.connections.NewPacketConnection(ctx, s.dialer, conn, metadata, func(err error) {
		stop()
		done()
		onClose(err)
	})
}

// RouteConnection serves handlers that still use the blocking interface,
// such as Shadowsocks and UoT. It returns once the connection is done.
func (s *Server) RouteConnection(ctx context.Context, conn net.Conn, metadata boxAdapter.InboundContext) error {
	done := make(chan error, 1)
	s.RouteConnectionEx(ctx, conn, metadata, func(err error) { done <- err })
	return <-done
}

func (s *Server) RoutePacketConnection(ctx context.Context, conn N.PacketConn, metadata boxAdapter.InboundContext) error {
	done := make(chan error, 1)
	s.RoutePacketConnectionEx(ctx, conn, metadata, func(err error) { done <- err })
	return <-done
}

// onceClose makes onClose safe to call more than once, and to call at all:
// node servers pass nil for connections nobody waits on.
func onceClose(onClose N.CloseHandlerFunc) N.CloseHandlerFunc {
	if onClose == nil {
		return func(error) {}
	}
	return N.OnceClose(onClose)
}

// logRefusal logs a refused connection. Detect rule hits are logged each
// time, as before; the abuse guard logs its own refusals, rate limited, so
// here they only go to debug.
func (s *Server) logRefusal(ctx context.Context, user *userState, err error) {
	if errors.As(err, new(abuseRefusal)) {
		s.logger.DebugContext(ctx, "[", user.id, "] ", err)
	} else {
		s.logger.InfoContext(ctx, "[", user.id, "] ", err)
	}
}

func (s *Server) logAccessAllow(user *userState, metadata boxAdapter.InboundContext, network string) {
	if s.accessLog == nil {
		return
	}
	var resolved []netip.Addr
	if len(metadata.DestinationAddresses) > 0 {
		resolved = append([]netip.Addr(nil), metadata.DestinationAddresses...)
	}
	s.accessLog.log(accessEntry{
		server:      s.accessLogTag,
		action:      "allow",
		userID:      user.id,
		source:      metadata.Source.Addr,
		network:     network,
		destination: metadata.Destination,
		resolved:    resolved,
		host:        metadata.Domain,
	})
}

func (s *Server) logAccessRefuse(user *userState, metadata boxAdapter.InboundContext, network string, err error) {
	if s.accessLog == nil || err == nil {
		return
	}
	var resolved []netip.Addr
	if len(metadata.DestinationAddresses) > 0 {
		resolved = append([]netip.Addr(nil), metadata.DestinationAddresses...)
	}
	s.accessLog.log(accessEntry{
		server:      s.accessLogTag,
		action:      "refuse",
		userID:      user.id,
		source:      metadata.Source.Addr,
		network:     network,
		destination: metadata.Destination,
		resolved:    resolved,
		host:        metadata.Domain,
		reason:      err.Error(),
	})
}

func (s *Server) connectionUser(ctx context.Context) (*userState, error) {
	userID, loaded := auth.UserFromContext[int](ctx)
	if !loaded {
		return nil, E.New("connection without user")
	}
	user := s.users.get(userID)
	if user == nil {
		// Removed between authentication and routing.
		return nil, E.New("user ", userID, " is no longer served")
	}
	return user, nil
}

// trackingDestination returns the resolved IP destination when available so
// wildcard subdomains or mixed-case FQDNs targeting one IP share abuse counters.
func trackingDestination(metadata boxAdapter.InboundContext) M.Socksaddr {
	if metadata.Destination.IsFqdn() && len(metadata.DestinationAddresses) > 0 {
		return M.SocksaddrFrom(metadata.DestinationAddresses[0], metadata.Destination.Port)
	}
	return metadata.Destination
}

var streamSniffers = []sniff.StreamSniffer{
	sniff.TLSClientHello,
	sniff.HTTPHost,
	sniff.StreamDomainNameQuery,
	sniff.BitTorrent,
	sniff.SSH,
	sniff.RDP,
}

var packetSniffers = []sniff.PacketSniffer{
	sniff.QUICClientHello,
	sniff.DomainNameQuery,
	sniff.STUNMessage,
	sniff.UTP,
	sniff.UDPTracker,
	sniff.DTLSRecord,
}

// inspectStream peeks at the first payload and refuses the connection when a
// detect rule matches or the abuse guard finds P2P, exploits or mining.
func (s *Server) inspectStream(ctx context.Context, conn net.Conn, metadata *boxAdapter.InboundContext, user *userState) (net.Conn, error) {
	var payload []byte
	var buffer *buf.Buffer
	if !sniff.Skip(metadata) {
		if deadline.NeedAdditionalReadDeadline(conn) {
			conn = deadline.NewConn(conn)
		}
		buffer = buf.NewSize(streamInspectBufferSize)
		// A server-first protocol sends nothing until the timeout; that is fine.
		peekErr := sniff.PeekStream(ctx, metadata, conn, nil, buffer, 0, streamSniffers...)
		if buffer.IsEmpty() && peekErr != nil && !E.IsTimeout(peekErr) {
			buffer.Release()
			return conn, peekErr
		}
		payload = buffer.Bytes()
	}
	rule, hit := s.auditor.match(destinationHost(metadata.Destination), metadata.Domain, payload)
	var err error
	if hit {
		s.auditor.record(user.id, rule.ID)
		err = E.New("blocked by detect rule ", rule.ID, ": ", metadata.Destination)
	} else {
		err = s.abuse.checkStream(ctx, user, metadata, payload)
	}
	if buffer != nil {
		if buffer.IsEmpty() {
			buffer.Release()
		} else {
			conn = bufio.NewCachedConn(conn, buffer)
		}
	}
	return conn, err
}

func (s *Server) inspectPacket(ctx context.Context, conn N.PacketConn, metadata *boxAdapter.InboundContext, user *userState) (N.PacketConn, error) {
	if deadline.NeedAdditionalReadDeadline(conn) {
		conn = deadline.NewPacketConn(bufio.NewNetPacketConn(conn))
	}
	if err := conn.SetReadDeadline(time.Now().Add(C.TCPTimeout)); err != nil {
		conn = deadline.NewPacketConn(bufio.NewNetPacketConn(conn))
		_ = conn.SetReadDeadline(time.Now().Add(C.TCPTimeout))
	}
	buffer := buf.NewPacket()
	destination, err := conn.ReadPacket(buffer)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		buffer.Release()
		return conn, err
	}
	if !metadata.Destination.IsValid() || metadata.Destination.Addr.IsUnspecified() {
		metadata.Destination = destination
	}
	_ = sniff.PeekPacket(ctx, metadata, buffer.Bytes(), packetSniffers...)
	rule, hit := s.auditor.match(destinationHost(destination), metadata.Domain, buffer.Bytes())
	if hit {
		s.auditor.record(user.id, rule.ID)
		err = E.New("blocked by detect rule ", rule.ID, ": ", destination)
	} else {
		err = s.abuse.checkPacket(ctx, user, metadata, buffer.Bytes())
	}
	conn = bufio.NewCachedPacketConn(conn, buffer, destination)
	return conn, err
}

func destinationHost(destination M.Socksaddr) string {
	if destination.IsFqdn() {
		return destination.Fqdn
	}
	if destination.Addr.IsValid() {
		return destination.Addr.String()
	}
	return ""
}

// resolve looks up a domain destination, unless a front proxy should get it
// unresolved. sing-box's dialer only accepts addresses.
func (s *Server) resolve(ctx context.Context, metadata *boxAdapter.InboundContext) error {
	if !s.resolveDomain || !metadata.Destination.IsFqdn() || len(metadata.DestinationAddresses) > 0 {
		return nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, C.DNSTimeout)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", metadata.Destination.Fqdn)
	if err != nil {
		return E.Cause(err, "lookup ", metadata.Destination.Fqdn)
	}
	metadata.DestinationAddresses = common.Map(addresses, netip.Addr.Unmap)
	return nil
}
