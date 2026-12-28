package nextserver_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	nextserver "github.com/The-NeXT-Project/NeXT-Server"
	"github.com/The-NeXT-Project/NeXT-Server/option"

	boxOption "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

func TestAccessLogEndToEnd(t *testing.T) {
	t.Parallel()
	tcpEcho, udpEcho1 := startEcho(t)
	_, udpEcho2 := startEcho(t)
	port := freePort(t)
	_, panelServer := newFakePanel(t, 14, map[string]any{"offset_port_node": port, "host": "node.example.com"}, testUsers())

	logPath := filepath.Join(t.TempDir(), "access.log")
	listen := badoption.Addr(M.ParseAddr("127.0.0.1"))
	serverOptions := option.ServerOptions{
		URL:                      panelServer.URL,
		Key:                      panelKey,
		PullInterval:             badoption.Duration(150 * time.Millisecond),
		PushInterval:             badoption.Duration(150 * time.Millisecond),
		AllowPrivateDestinations: true,
		Abuse: &option.AbuseOptions{
			BlockedPorts: option.AbuseBlockedPortsOptions{Ports: []uint16{25}},
		},
	}
	serverOptions.Listen = &listen

	instance, err := nextserver.New(context.Background(), option.Options{
		Log:       &boxOption.LogOptions{Level: logLevel()},
		AccessLog: &option.AccessLogOptions{Path: logPath},
		Servers:   []option.ServerOptions{serverOptions},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })

	dialer := startClient(t, map[string]any{
		"type":        "trojan",
		"server":      "127.0.0.1",
		"server_port": port,
		"password":    userUUID,
		"tls":         insecureTLS(),
	})

	tcpDst := M.ParseSocksaddrHostPort("127.0.0.1", uint16(tcpEcho))
	if !echoes(dialer, tcpDst, []byte("GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n")) {
		t.Fatal("allowed TCP echo failed")
	}

	// Refused connection (blocked port 25).
	_ = echoes(dialer, M.ParseSocksaddrHostPort("127.0.0.1", 25), []byte("EHLO test\r\n"))

	// Full-cone UDP session reaching two distinct destinations.
	udpDst1 := M.ParseSocksaddrHostPort("127.0.0.1", uint16(udpEcho1))
	udpDst2 := M.ParseSocksaddrHostPort("127.0.0.1", uint16(udpEcho2))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialer.ListenPacket(ctx, udpDst1)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if !udpEchoes(conn, udpDst1, []byte("ping1"), 5) {
		t.Fatal("UDP echo 1 failed")
	}
	if !udpEchoes(conn, udpDst2, []byte("ping2"), 5) {
		t.Fatal("UDP echo 2 failed")
	}

	wantTCP := "dst=127.0.0.1:" + strconv.Itoa(tcpEcho)
	wantRefuse := "dst=127.0.0.1:25"
	wantUDP1 := "dst=127.0.0.1:" + strconv.Itoa(udpEcho1)
	wantUDP2 := "dst=127.0.0.1:" + strconv.Itoa(udpEcho2)

	eventually(t, 5*time.Second, "access log entries", func() bool {
		data, err := os.ReadFile(logPath)
		if err != nil {
			return false
		}
		text := string(data)
		return strings.Contains(text, "act=allow user=1") &&
			strings.Contains(text, "net=tcp "+wantTCP) &&
			strings.Contains(text, "act=refuse user=1") &&
			strings.Contains(text, "net=tcp "+wantRefuse) &&
			strings.Contains(text, "net=udp "+wantUDP1) &&
			strings.Contains(text, "net=udp "+wantUDP2)
	})
}
