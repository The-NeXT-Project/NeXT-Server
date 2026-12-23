package nextserver

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	boxAdapter "github.com/sagernet/sing-box/adapter"
	boxDialer "github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Networks a user must not reach beyond those netip.Addr classifies.
var privatePrefixes = []netip.Prefix{
	// "This network": Linux connects 0.0.0.0/8 to the node itself.
	netip.MustParsePrefix("0.0.0.0/8"),
	// Carrier-grade NAT, which Tailscale uses too.
	netip.MustParsePrefix("100.64.0.0/10"),
	// IETF protocol assignments (DS-Lite, NAT64/PCP discovery).
	netip.MustParsePrefix("192.0.0.0/24"),
	// Benchmarking / proxy fake-IP / internal overlays (RFC 2544).
	netip.MustParsePrefix("198.18.0.0/15"),
	// Reserved / Class E (includes 255.255.255.255/32).
	netip.MustParsePrefix("240.0.0.0/4"),
	// IPv6 NAT64 well-known and local-use prefixes (RFC 6052, RFC 8215).
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	// IPv6 discard-only (RFC 6666), SIIT IPv4-translated (RFC 2765) and
	// deprecated site-local (RFC 3879).
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("fec0::/10"),
}

func isLocalhostDomain(fqdn string) bool {
	name := strings.TrimSuffix(strings.ToLower(fqdn), ".")
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

// privateAddress reports whether addr is the node itself or a network only
// the node can reach: loopback, private and link-local networks (a cloud's
// metadata service among them), multicast and broadcast.
func privateAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, prefix := range privatePrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// localAddresses are the addresses of the node's own interfaces, public ones
// included: a service listening on all interfaces is as much the node's as
// one on loopback, and through the proxy its connections come from the
// node itself, past firewall rules that allow the node's own addresses. A
// node behind 1:1 NAT (most clouds) does not see its public address here;
// reaching that address goes through the NAT and arrives from outside.
type localAddresses struct {
	current atomic.Pointer[map[netip.Addr]struct{}]
}

// refresh reads the interface addresses again. They change when a PPPoE or
// DHCP node gets a new address, so the pull loop calls it every time.
func (l *localAddresses) refresh() error {
	interfaceAddresses, err := net.InterfaceAddrs()
	if err != nil {
		return E.Cause(err, "list interface addresses")
	}
	set := make(map[netip.Addr]struct{}, len(interfaceAddresses))
	for _, address := range interfaceAddresses {
		prefix, isPrefix := address.(*net.IPNet)
		if !isPrefix {
			continue
		}
		if addr, valid := netip.AddrFromSlice(prefix.IP); valid {
			set[addr.Unmap()] = struct{}{}
		}
	}
	l.current.Store(&set)
	return nil
}

func (l *localAddresses) set(addresses ...netip.Addr) {
	set := make(map[netip.Addr]struct{}, len(addresses))
	for _, addr := range addresses {
		set[addr.Unmap()] = struct{}{}
	}
	l.current.Store(&set)
}

func (l *localAddresses) contains(addr netip.Addr) bool {
	if l == nil {
		return false
	}
	set := l.current.Load()
	if set == nil {
		return false
	}
	_, found := (*set)[addr.Unmap()]
	return found
}

// refusedAddress reports whether users must not reach addr: the node's own
// addresses and the networks only it can reach.
func (l *localAddresses) refusedAddress(addr netip.Addr) bool {
	return privateAddress(addr) || l.contains(addr)
}

// checkDestination keeps users off the node and its networks, unless
// allow_private_destinations is set. A domain keeps its public addresses.
func (s *Server) checkDestination(metadata *boxAdapter.InboundContext) error {
	if s.options.AllowPrivateDestinations {
		return nil
	}
	if metadata.Destination.IsIP() && s.local.refusedAddress(metadata.Destination.Addr) {
		return E.New("private destination refused: ", metadata.Destination)
	}
	if metadata.Destination.IsFqdn() && isLocalhostDomain(metadata.Destination.Fqdn) {
		return E.New("private destination refused: ", metadata.Destination)
	}
	if len(metadata.DestinationAddresses) > 0 {
		public := common.Filter(metadata.DestinationAddresses, func(addr netip.Addr) bool { return !s.local.refusedAddress(addr) })
		if len(public) == 0 {
			return E.New("private destination refused: ", metadata.Destination, " resolves to [",
				strings.Join(common.Map(metadata.DestinationAddresses, netip.Addr.String), ","), "]")
		}
		metadata.DestinationAddresses = public
	}
	return nil
}

// privateFilterDialer refuses what checkDestination refuses, for what never
// passes the router: a UDP session sends each packet where it says, and only
// the first destination is routed.
type privateFilterDialer struct {
	N.Dialer
	// passDomains leaves domains to a front proxy that resolves them itself.
	passDomains bool
	local       *localAddresses
}

var _ boxDialer.ParallelNetworkDialer = (*privateFilterDialer)(nil)

func (d *privateFilterDialer) refuses(destination M.Socksaddr) bool {
	if destination.IsFqdn() {
		if isLocalhostDomain(destination.Fqdn) {
			return true
		}
		return !d.passDomains
	}
	// An unresolved domain written to a UDP socket arrives with no address,
	// which the kernel sends to the node itself.
	return !destination.Addr.IsValid() || d.local.refusedAddress(destination.Addr)
}

func (d *privateFilterDialer) filterAddresses(destination M.Socksaddr, addresses []netip.Addr) ([]netip.Addr, error) {
	if len(addresses) == 0 {
		if d.refuses(destination) {
			return nil, E.New("private destination refused: ", destination)
		}
		return nil, nil
	}
	public := common.Filter(addresses, func(addr netip.Addr) bool { return !d.local.refusedAddress(addr) })
	if len(public) == 0 {
		return nil, E.New("private destination refused: ", destination)
	}
	return public, nil
}

func (d *privateFilterDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if d.refuses(destination) {
		return nil, E.New("private destination refused: ", destination)
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

func (d *privateFilterDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	addresses, err := d.filterAddresses(destination, destinationAddresses)
	if err != nil {
		return nil, err
	}
	if parallelDialer, ok := d.Dialer.(boxDialer.ParallelNetworkDialer); ok {
		return parallelDialer.DialParallelNetwork(ctx, network, destination, addresses, strategy, fallbackDelay)
	}
	if len(addresses) > 0 {
		return N.DialSerial(ctx, d.Dialer, network, destination, addresses)
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

func (d *privateFilterDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if d.refuses(destination) {
		return nil, E.New("private destination refused: ", destination)
	}
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return &privateFilterPacketConn{NetPacketConn: bufio.NewPacketConn(conn), dialer: d}, nil
}

func (d *privateFilterDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	addresses, err := d.filterAddresses(destination, destinationAddresses)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	var (
		conn net.PacketConn
		addr netip.Addr
	)
	if parallelDialer, ok := d.Dialer.(boxDialer.ParallelNetworkDialer); ok {
		conn, addr, err = parallelDialer.ListenSerialNetworkPacket(ctx, destination, addresses, strategy)
	} else if len(addresses) > 0 {
		conn, addr, err = N.ListenSerial(ctx, d.Dialer, destination, addresses)
	} else {
		conn, err = d.Dialer.ListenPacket(ctx, destination)
	}
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return &privateFilterPacketConn{NetPacketConn: bufio.NewPacketConn(conn), dialer: d}, addr, nil
}

// privateFilterPacketConn drops packets to refused destinations, as a
// firewall would, so that the rest of the session carries on. It only
// filters writes, so reads unwrap directly to the underlying socket (keeping
// recvmmsg/zero-copy packet reads active).
type privateFilterPacketConn struct {
	N.NetPacketConn
	dialer *privateFilterDialer
}

func (c *privateFilterPacketConn) Upstream() any {
	return c.NetPacketConn
}

func (c *privateFilterPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *privateFilterPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if c.dialer.refuses(destination) {
		buffer.Release()
		return nil
	}
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *privateFilterPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.dialer.refuses(M.SocksaddrFromNet(addr)) {
		return len(p), nil
	}
	return c.NetPacketConn.WriteTo(p, addr)
}
