package abuse

import (
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

var start = time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)

func destination(host string, port uint16) M.Socksaddr {
	return M.ParseSocksaddrHostPort(host, port)
}

func TestFloodPerDestination(t *testing.T) {
	limits := &Limits{FloodWindow: 10 * time.Second, ConnectionsPerDestination: 3}
	var tracker Tracker
	target := destination("203.0.113.1", 443)
	for i := 0; i < 3; i++ {
		if verdict, crossed := tracker.Connect(limits, start, target); crossed {
			t.Fatal("crossed at connection ", i+1, ": ", verdict.Reason)
		}
	}
	// Other destinations have their own count.
	if _, crossed := tracker.Connect(limits, start, destination("203.0.113.2", 443)); crossed {
		t.Fatal("another destination crossed")
	}
	verdict, crossed := tracker.Connect(limits, start.Add(9*time.Second), target)
	if !crossed || verdict.Kind != Flood || !strings.Contains(verdict.Reason, "203.0.113.1:443") {
		t.Fatalf("fourth connection within the window: %v %+v", crossed, verdict)
	}
	// Crossing starts afresh, and a new window forgets the old count.
	for i := 0; i < 3; i++ {
		tracker.Connect(limits, start.Add(9*time.Second), target)
	}
	if _, crossed := tracker.Connect(limits, start.Add(20*time.Second), target); crossed {
		t.Fatal("the count carried over into a new window")
	}
}

func TestFloodTotal(t *testing.T) {
	limits := &Limits{FloodWindow: 10 * time.Second, Connections: 5}
	var tracker Tracker
	for i := 0; i < 5; i++ {
		if _, crossed := tracker.Connect(limits, start, destination("203.0.113.1", uint16(1000+i))); crossed {
			t.Fatal("crossed early")
		}
	}
	if verdict, crossed := tracker.Connect(limits, start, destination("198.51.100.1", 80)); !crossed || verdict.Kind != Flood || !strings.Contains(verdict.Reason, "198.51.100.1:80") {
		t.Fatalf("sixth connection did not cross with destination: %v %+v", crossed, verdict)
	}
}

func TestPortsPerHost(t *testing.T) {
	limits := &Limits{ScanWindow: time.Minute, PortsPerHost: 3}
	var tracker Tracker
	for port := uint16(1); port <= 3; port++ {
		// Repeated connections to one port count once.
		for i := 0; i < 5; i++ {
			if _, crossed := tracker.Connect(limits, start, destination("203.0.113.1", port)); crossed {
				t.Fatal("crossed early")
			}
		}
	}
	// IPv4-mapped IPv6 is the same host.
	verdict, crossed := tracker.Connect(limits, start, destination("::ffff:203.0.113.1", 4))
	if !crossed || verdict.Kind != PortScan || !strings.Contains(verdict.Reason, "4 ports of 203.0.113.1") {
		t.Fatalf("fourth port: %v %+v", crossed, verdict)
	}
}

func TestFailedDestinations(t *testing.T) {
	limits := &Limits{ScanWindow: time.Minute, FailedDestinations: 3}
	var tracker Tracker
	for i := 0; i < 3; i++ {
		for repeat := 0; repeat < 3; repeat++ {
			if _, crossed := tracker.Fail(limits, start, destination("203.0.113.1", uint16(22+i))); crossed {
				t.Fatal("crossed early")
			}
		}
	}
	if _, crossed := tracker.Fail(limits, start.Add(time.Minute), destination("203.0.113.9", 22)); crossed {
		t.Fatal("the count carried over into a new window")
	}
	for i := 0; i < 2; i++ {
		tracker.Fail(limits, start.Add(time.Minute), destination("203.0.113.10", uint16(22+i)))
	}
	if verdict, crossed := tracker.Fail(limits, start.Add(time.Minute), destination("203.0.113.11", 22)); !crossed || verdict.Kind != PortScan || !strings.Contains(verdict.Reason, "203.0.113.11:22") {
		t.Fatalf("fourth failed destination did not cross with destination: %v %+v", crossed, verdict)
	}
}

func TestDisabledLimits(t *testing.T) {
	var tracker Tracker
	limits := &Limits{}
	for i := 0; i < 10000; i++ {
		if _, crossed := tracker.Connect(limits, start, destination("203.0.113.1", uint16(i))); crossed {
			t.Fatal("crossed without limits")
		}
		if _, crossed := tracker.Fail(limits, start, destination("203.0.113.1", uint16(i))); crossed {
			t.Fatal("crossed without limits")
		}
	}
}

func TestMemoryBound(t *testing.T) {
	limits := &Limits{ScanWindow: time.Minute, FailedDestinations: 1 << 30, FloodWindow: time.Minute, ConnectionsPerDestination: 1 << 30, PortsPerHost: 1 << 30}
	var tracker Tracker
	for i := 0; i < 3*maxKeys; i++ {
		target := destination("203.0.113.1", uint16(i))
		tracker.Connect(limits, start, target)
		tracker.Fail(limits, start, target)
	}
	if len(tracker.scan.failed) > maxKeys || len(tracker.scan.hostPorts) > maxKeys || len(tracker.flood.destinations) > maxKeys {
		t.Fatal("a window grew past maxKeys")
	}
}

func TestBanAndNotice(t *testing.T) {
	var tracker Tracker
	if tracker.Banned(start) {
		t.Fatal("banned from the start")
	}
	tracker.Ban(start.Add(time.Minute))
	if !tracker.Banned(start.Add(59*time.Second)) || tracker.Banned(start.Add(time.Minute)) {
		t.Fatal("ban does not last exactly a minute")
	}
	if !tracker.Notice(P2P, start, time.Minute) {
		t.Fatal("first hit not noticed")
	}
	if tracker.Notice(P2P, start.Add(30*time.Second), time.Minute) {
		t.Fatal("repeat within the interval noticed")
	}
	if !tracker.Notice(BlockedPort, start.Add(30*time.Second), time.Minute) {
		t.Fatal("another kind shares the interval")
	}
	if !tracker.Notice(P2P, start.Add(time.Minute), time.Minute) {
		t.Fatal("hit after the interval not noticed")
	}
}

func TestLogin(t *testing.T) {
	limits := &Limits{LoginWindow: time.Minute, LoginHosts: 3, LoginConnectionsPerDestination: 4}
	var tracker Tracker
	// One host over and over, as Git over SSH does, counts as one host.
	for i := 0; i < 4; i++ {
		if _, crossed := tracker.Login(limits, start, destination("github.com", 22)); crossed {
			t.Fatal("crossed at connection ", i+1)
		}
	}
	verdict, crossed := tracker.Login(limits, start, destination("github.com", 22))
	if !crossed || verdict.Kind != BruteForce || !strings.Contains(verdict.Reason, "github.com:22") {
		t.Fatalf("fifth connection to one host: %v %+v", crossed, verdict)
	}
	// Ports of one host count as one host; a fourth host crosses.
	tracker.Login(limits, start, destination("203.0.113.1", 22))
	tracker.Login(limits, start, destination("203.0.113.1", 3389))
	tracker.Login(limits, start, destination("203.0.113.2", 22))
	tracker.Login(limits, start, destination("2001:db8::1", 22))
	verdict, crossed = tracker.Login(limits, start, destination("203.0.113.4", 3306))
	if !crossed || !strings.Contains(verdict.Reason, "4 hosts") || !strings.Contains(verdict.Reason, "203.0.113.4:3306") {
		t.Fatalf("fourth host: %v %+v", crossed, verdict)
	}
	if _, crossed = tracker.Login(limits, start.Add(time.Minute), destination("203.0.113.5", 22)); crossed {
		t.Fatal("the count carried over into a new window")
	}
}

func TestFQDNNormalizationAndUDPFloodAndPrune(t *testing.T) {
	limits := &Limits{
		ScanWindow:                     time.Minute,
		PortsPerHost:                   2,
		FloodWindow:                    10 * time.Second,
		Connections:                    5,
		ConnectionsPerDestination:      2,
		LoginWindow:                    time.Minute,
		LoginConnectionsPerDestination: 2,
	}
	var tracker Tracker
	// Case and trailing-dot variants of a domain count as one host/destination.
	if _, crossed := tracker.Login(limits, start, destination("SSH.Example.COM", 22)); crossed {
		t.Fatal("crossed early")
	}
	if _, crossed := tracker.Login(limits, start, destination("ssh.example.com.", 22)); crossed {
		t.Fatal("crossed early")
	}
	if verdict, crossed := tracker.Login(limits, start, destination("ssh.example.com", 22)); !crossed || verdict.Kind != BruteForce {
		t.Fatalf("case/dot variants bypassed login limit: %v %+v", crossed, verdict)
	}

	// UDP session floods trip flood thresholds.
	target := destination("203.0.113.10", 53)
	for i := 0; i < 2; i++ {
		if _, crossed := tracker.ConnectUDP(limits, start, target); crossed {
			t.Fatal("UDP crossed early")
		}
	}
	if verdict, crossed := tracker.ConnectUDP(limits, start, target); !crossed || verdict.Kind != Flood {
		t.Fatalf("UDP flood did not trip: %v %+v", crossed, verdict)
	}

	// Prune releases expired windows while keeping active ones.
	tracker.Connect(limits, start, destination("203.0.113.20", 80))
	tracker.Prune(limits, start.Add(5*time.Second))
	if tracker.flood.total == 0 {
		t.Fatal("pruned an active flood window")
	}
	tracker.Prune(limits, start.Add(2*time.Minute))
	if tracker.flood.total != 0 || tracker.flood.destinations != nil || tracker.scan.hostPorts != nil {
		t.Fatal("expired windows not pruned")
	}
}
