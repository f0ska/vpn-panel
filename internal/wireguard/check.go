package wireguard

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	checkTimeout = 2 * time.Second
	// soBindToIfindex is SO_BINDTOIFINDEX, which package syscall lacks.
	soBindToIfindex = 62
)

// CheckVPN asks the DNS server of the active link through that link and
// returns the round-trip time. It takes at most 2 seconds.
func (c *Client) CheckVPN(ctx context.Context) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	link, err := c.active()
	if err != nil {
		return 0, err
	}
	dns, err := linkDNS(ctx, link)
	if err != nil {
		return 0, err
	}
	if !dns.server.IsValid() {
		return 0, fmt.Errorf("для %s не задано DNS-сервер", link.Name)
	}
	roundTrip, err := queryDNS(ctx, dns.server, link.Index)
	if err != nil {
		return 0, fmt.Errorf("DNS-сервер %s не відповів: %w", dns.server.Addr(), err)
	}
	if current, err := c.active(); err != nil || current != link {
		return 0, errNoActiveLink
	}
	return roundTrip, nil
}

// queryDNS succeeds on any response to its query, whatever the response code.
func queryDNS(ctx context.Context, server netip.AddrPort, ifindex int) (time.Duration, error) {
	question := dnsmessage.Question{
		// Resolvers answer this name themselves, so the time excludes recursion.
		Name:  dnsmessage.MustNewName("localhost."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}
	packet, err := query.Pack()
	if err != nil {
		return 0, err
	}

	dialer := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		err := raw.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soBindToIfindex, ifindex)
		})
		return errors.Join(err, bindErr)
	}}
	conn, err := dialer.DialContext(ctx, "udp", server.String())
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()

	sent := time.Now()
	if _, err := conn.Write(packet); err != nil {
		return 0, err
	}
	buffer := make([]byte, 64<<10)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return 0, err
		}
		if answers(buffer[:n], query.ID, question) {
			return time.Since(sent), nil
		}
	}
}

func answers(packet []byte, id uint16, question dnsmessage.Question) bool {
	var parser dnsmessage.Parser
	header, err := parser.Start(packet)
	if err != nil || !header.Response || header.ID != id {
		return false
	}
	questions, err := parser.AllQuestions()
	if err != nil {
		return false
	}
	if len(questions) == 0 {
		// A server may omit the question when it reports an error.
		return header.RCode != dnsmessage.RCodeSuccess
	}
	return len(questions) == 1 &&
		strings.EqualFold(questions[0].Name.String(), question.Name.String()) &&
		questions[0].Type == question.Type && questions[0].Class == question.Class
}
