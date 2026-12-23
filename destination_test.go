package nextserver

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	boxAdapter "github.com/sagernet/sing-box/adapter"
	boxDialer "github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/The-NeXT-Project/NeXT-Server/option"
)

func TestPrivateAddress(t *testing.T) {
	for _, address := range []string{
		"127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "fc00::1",
		"169.254.169.254", "fe80::1", "100.64.0.1", "0.0.0.0", "0.1.2.3", "::",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "224.0.0.1", "ff02::1", "255.255.255.255",
		"192.0.0.1", "198.18.0.1", "240.0.0.1",
		"64:ff9b::169.254.169.254", "64:ff9b:1::127.0.0.1", "100::1", "::ffff:0:127.0.0.1", "fec0::1",
	} {
		if !privateAddress(netip.MustParseAddr(address)) {
			t.Error(address, " is not private")
		}
	}
	for _, address := range []string{"1.1.1.1", "8.8.8.8", "2606:4700::1111", "100.128.0.1", "172.32.0.1", "::ffff:1.1.1.1"} {
		if privateAddress(netip.MustParseAddr(address)) {
			t.Error(address, " is private")
		}
	}
}

func TestCheckDestination(t *testing.T) {
	server := &Server{}
	metadata := boxAdapter.InboundContext{
		Destination:          M.ParseSocksaddrHostPort("example.com", 443),
		DestinationAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("93.184.215.14")},
	}
	if err := server.checkDestination(&metadata); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(metadata.DestinationAddresses, []netip.Addr{netip.MustParseAddr("93.184.215.14")}) {
		t.Error("kept ", metadata.DestinationAddresses)
	}
	metadata.DestinationAddresses = []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	if server.checkDestination(&metadata) == nil {
		t.Error("allowed a domain with private addresses only")
	}
	metadata = boxAdapter.InboundContext{Destination: M.ParseSocksaddrHostPort("169.254.169.254", 80)}
	if server.checkDestination(&metadata) == nil {
		t.Error("allowed the metadata service")
	}
	server.options = option.ServerOptions{AllowPrivateDestinations: true}
	if err := server.checkDestination(&metadata); err != nil {
		t.Error("refused with allow_private_destinations: ", err)
	}
}

type recordingPacketConn struct {
	net.PacketConn
	written []string
}

func (c *recordingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.written = append(c.written, addr.String())
	return len(p), nil
}

type packetDialer struct {
	N.Dialer
	conn *recordingPacketConn
}

func (d packetDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return d.conn, nil
}

// Packets after the first in a UDP session go where they say, past the router.
func TestPrivateFilterDropsLaterPackets(t *testing.T) {
	recorder := &recordingPacketConn{}
	dialer := &privateFilterDialer{Dialer: packetDialer{conn: recorder}}
	if _, err := dialer.ListenPacket(context.Background(), M.ParseSocksaddrHostPort("127.0.0.1", 53)); err == nil {
		t.Fatal("listened for a private first destination")
	}
	conn, err := dialer.ListenPacket(context.Background(), M.ParseSocksaddrHostPort("1.1.1.1", 53))
	if err != nil {
		t.Fatal(err)
	}
	packetConn := conn.(N.NetPacketConn)
	for _, destination := range []M.Socksaddr{
		M.ParseSocksaddrHostPort("1.1.1.1", 53),
		M.ParseSocksaddrHostPort("127.0.0.1", 22),
		M.ParseSocksaddrHostPort("example.com", 53),
		M.ParseSocksaddrHostPort("8.8.8.8", 53),
	} {
		if err = packetConn.WritePacket(buf.As([]byte("ping")).ToOwned(), destination); err != nil {
			t.Fatal(err)
		}
	}
	// An unresolved domain reaches WriteTo without an address.
	packetConn.WriteTo([]byte("ping"), &net.UDPAddr{Port: 22})
	if !slices.Equal(recorder.written, []string{"1.1.1.1:53", "8.8.8.8:53"}) {
		t.Error("wrote to ", recorder.written)
	}
}

func TestOwnAddressesRefused(t *testing.T) {
	local := &localAddresses{}
	if err := local.refresh(); err != nil {
		t.Fatal(err)
	}
	if !local.contains(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("interface addresses miss loopback")
	}

	own, ownV6 := netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2602:f378::5")
	local.set(own, ownV6)
	server := &Server{local: local}
	for _, destination := range []string{"203.0.113.5", "::ffff:203.0.113.5", "2602:f378::5"} {
		metadata := boxAdapter.InboundContext{Destination: M.ParseSocksaddrHostPort(destination, 10050)}
		if server.checkDestination(&metadata) == nil {
			t.Error("allowed the node's own address ", destination)
		}
	}
	metadata := boxAdapter.InboundContext{
		Destination:          M.ParseSocksaddrHostPort("node.example.com", 22),
		DestinationAddresses: []netip.Addr{own, ownV6, netip.MustParseAddr("93.184.215.14")},
	}
	if err := server.checkDestination(&metadata); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(metadata.DestinationAddresses, []netip.Addr{netip.MustParseAddr("93.184.215.14")}) {
		t.Error("kept ", metadata.DestinationAddresses)
	}
	metadata = boxAdapter.InboundContext{Destination: M.ParseSocksaddrHostPort("203.0.113.6", 22)}
	if err := server.checkDestination(&metadata); err != nil {
		t.Error("refused a neighbour: ", err)
	}

	recorder := &recordingPacketConn{}
	dialer := &privateFilterDialer{Dialer: packetDialer{conn: recorder}, local: local}
	if _, err := dialer.ListenPacket(context.Background(), M.ParseSocksaddrHostPort("203.0.113.5", 53)); err == nil {
		t.Fatal("listened for the node's own address")
	}
	conn, err := dialer.ListenPacket(context.Background(), M.ParseSocksaddrHostPort("1.1.1.1", 53))
	if err != nil {
		t.Fatal(err)
	}
	conn.(N.NetPacketConn).WritePacket(buf.As([]byte("ping")).ToOwned(), M.ParseSocksaddrHostPort("2602:f378::5", 53))
	if len(recorder.written) > 0 {
		t.Error("wrote to ", recorder.written)
	}
	if !conn.(*privateFilterPacketConn).ReaderReplaceable() || conn.(*privateFilterPacketConn).Upstream() == nil {
		t.Error("privateFilterPacketConn must allow read unwrapping for zero-copy UDP reads")
	}
}

type fakeParallelDialer struct {
	N.Dialer
	parallelCalled bool
	gotAddresses   []netip.Addr
}

func (d *fakeParallelDialer) DialParallelNetwork(_ context.Context, _ string, _ M.Socksaddr, addresses []netip.Addr, _ *C.NetworkStrategy, _ time.Duration) (net.Conn, error) {
	d.parallelCalled = true
	d.gotAddresses = addresses
	a, b := net.Pipe()
	b.Close()
	return a, nil
}

func (d *fakeParallelDialer) ListenSerialNetworkPacket(_ context.Context, _ M.Socksaddr, _ []netip.Addr, _ *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	return &recordingPacketConn{}, netip.Addr{}, nil
}

func TestPrivateFilterForwardsParallelDialAndBlocksLocalhost(t *testing.T) {
	base := &fakeParallelDialer{}
	var d boxDialer.ParallelNetworkDialer = &privateFilterDialer{Dialer: base, passDomains: true}
	for _, host := range []string{"localhost", "LOCALHOST.", "app.localhost"} {
		if _, err := d.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddrHostPort(host, 80)); err == nil {
			t.Errorf("allowed %s with passDomains=true", host)
		}
	}
	conn, err := d.DialParallelNetwork(
		context.Background(),
		N.NetworkTCP,
		M.ParseSocksaddrHostPort("example.com", 443),
		[]netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("64:ff9b::127.0.0.1"), netip.MustParseAddr("93.184.215.14")},
		nil,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !base.parallelCalled || !slices.Equal(base.gotAddresses, []netip.Addr{netip.MustParseAddr("93.184.215.14")}) {
		t.Fatalf("parallel dialer called=%v addresses=%v", base.parallelCalled, base.gotAddresses)
	}
}
