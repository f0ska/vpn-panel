package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

const checkTimeout = 5 * time.Second

var (
	errNoListener = errors.New("ssh ще не слухає порт SOCKS")
	// errNoReply means that the connection was closed after the CONNECT request
	// instead of a reply.
	errNoReply = errors.New("з'єднання закрито без відповіді")
)

// Check opens a connection through the proxy of p to the SSH server of bastion.
// It takes at most 5 seconds and returns ErrPortConflict when another process
// listens on the port and could answer instead of p.
func (t *Tunnel) Check(ctx context.Context, p *Process) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if err := t.requireOwnListener(p); err != nil {
		return err
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(t.port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()

	// Both outcomes prove that bastion answered: ssh replies only once bastion
	// has opened the channel, and closes the connection when bastion refuses it.
	err = socksConnect(conn, netip.MustParseAddrPort("127.0.0.1:22"))
	if errors.Is(err, errNoReply) {
		// The end of ssh itself also closes the connection.
		return t.requireOwnListener(p)
	}
	if err != nil {
		return fmt.Errorf("SOCKS: %w", err)
	}
	return nil
}

func (t *Tunnel) requireOwnListener(p *Process) error {
	listeners, err := t.listeners(p)
	switch {
	case err != nil:
		return err
	case listeners.foreign:
		return ErrPortConflict
	case !listeners.own:
		return errNoListener
	}
	return nil
}

// socksConnect requests a SOCKS5 CONNECT without authentication and waits for
// the result. It returns errNoReply if the connection is closed instead.
func socksConnect(conn net.Conn, target netip.AddrPort) error {
	const (
		version     = 5
		noAuth      = 0
		connect     = 1
		addressIPv4 = 1
	)
	if _, err := conn.Write([]byte{version, 1, noAuth}); err != nil {
		return err
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		return err
	}
	if method != [2]byte{version, noAuth} {
		return errors.New("неочікувана відповідь на вибір автентифікації")
	}

	address := target.Addr().As4()
	port := target.Port()
	command := append([]byte{version, connect, 0, addressIPv4}, address[:]...)
	if _, err := conn.Write(append(command, byte(port>>8), byte(port))); err != nil {
		return err
	}
	// The bound address that follows the result is not needed.
	var reply [2]byte
	n, err := io.ReadFull(conn, reply[:])
	if n == 0 && (errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
		return errNoReply
	}
	if err != nil {
		return err
	}
	if reply[0] != version || reply[1] != 0 {
		return fmt.Errorf("з'єднання відхилено, код %d", reply[1])
	}
	return nil
}
