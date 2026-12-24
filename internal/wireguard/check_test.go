package wireguard

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// newLoopbackClient returns a client whose active link is the loopback device,
// so that the check can reach a test DNS server through it.
func newLoopbackClient(t *testing.T, h *host, resolved string) *Client {
	t.Helper()
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	h.write("index", strconv.Itoa(loopback.Index-1))
	h.command("resolvectl", fmt.Sprintf(`#!/bin/sh
[ "$*" = "--json=short status wg0" ] || exit 1
cat <<'END'
[{"ifname":"wg0","ifindex":%d%s}]
END
`, loopback.Index, resolved))
	c := h.start()
	h.activate(c, WG0)
	return c
}

func serveDNS(t *testing.T, change func(*dnsmessage.Message)) (port int) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buffer[:n]) != nil {
				continue
			}
			msg.Response = true
			change(&msg)
			packet, _ := msg.Pack()
			conn.WriteTo(packet, from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func TestCheckVPN(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*dnsmessage.Message)
		passes bool
	}{
		"success":           {func(*dnsmessage.Message) {}, true},
		"refused":           {func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeRefused }, true},
		"other transaction": {func(m *dnsmessage.Message) { m.ID++ }, false},
		"not a response":    {func(m *dnsmessage.Message) { m.Response = false }, false},
	} {
		t.Run(name, func(t *testing.T) {
			port := serveDNS(t, tc.change)
			server := fmt.Sprintf(`{"addressString":"127.0.0.1","port":%d}`, port)
			c := newLoopbackClient(t, newHost(t), `,"currentServer":`+server+`,"servers":[{"addressString":"192.0.2.1","port":53},`+server+`]`)
			roundTrip, err := c.CheckVPN(context.Background())
			if (err == nil) != tc.passes || tc.passes && roundTrip <= 0 {
				t.Errorf("CheckVPN() = %v, %v", roundTrip, err)
			}
		})
	}

	t.Run("no DNS server", func(t *testing.T) {
		c := newLoopbackClient(t, newHost(t), "")
		if _, err := c.CheckVPN(context.Background()); err == nil || err.Error() != "для wg0 не задано DNS-сервер" {
			t.Errorf("CheckVPN() = %v", err)
		}
	})
	t.Run("link replaced by another process", func(t *testing.T) {
		port := serveDNS(t, func(*dnsmessage.Message) {})
		h := newHost(t)
		c := newLoopbackClient(t, h, fmt.Sprintf(`,"servers":[{"addressString":"127.0.0.1","port":%d}]`, port))
		if _, err := c.CheckVPN(context.Background()); err != nil {
			t.Fatal(err)
		}
		h.addForeignLink(WG0, "7")
		if _, err := c.CheckVPN(context.Background()); err == nil {
			t.Error("CheckVPN() passed for a link that is not own")
		}
	})
}

func TestDNSFacts(t *testing.T) {
	c := newLoopbackClient(t, newHost(t), `,"defaultRoute":false,"dnssec":"no","dnsOverTLS":"no",
"servers":[{"addressString":"192.0.2.1","port":53}],
"searchDomains":[{"name":"corp.example","routeOnly":true},{"name":"example.org","routeOnly":false}],
"scopes":[{"protocol":"dns"}]`)
	dns, err := c.DNS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := DNS{
		Servers: []string{"192.0.2.1"}, Scopes: []string{"DNS"}, DNSOverTLS: "no", DNSSEC: "no",
		Domains: []string{"~corp.example", "example.org"}, server: dns.server,
	}
	if !reflect.DeepEqual(dns, want) || dns.server.String() != "192.0.2.1:53" {
		t.Errorf("DNS() = %+v, want %+v", dns, want)
	}
}
