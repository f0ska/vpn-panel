package session

import (
	"context"
	"net/netip"
	"time"

	"vpn-panel/internal/tunnel"
	"vpn-panel/internal/wireguard"
)

// vpnBackend is the part of wireguard.Client the session uses. Activate, Peer,
// DNS, CheckVPN and Close may take long; the other methods return at once.
type vpnBackend interface {
	// Managed returns the interfaces to use, at least one, in their order of use.
	Managed() []wireguard.Interface
	// Unused returns the configured interfaces that are left out.
	Unused() []wireguard.Interface
	Activate(wireguard.Interface) (warnings []string, err error)
	Active() (wireguard.Link, bool)
	Conflicts() ([]wireguard.Interface, error)
	CheckVPN(context.Context) (time.Duration, error)
	Peer(context.Context) (wireguard.Peer, error)
	DNS(context.Context) (wireguard.DNS, error)
	Addresses() ([]string, error)
	Counters() (wireguard.Counters, error)
	Done() <-chan struct{}
	Close() error
	// PossiblyLeftUp is for use after Close.
	PossiblyLeftUp() (wireguard.Interface, bool)
}

type tunnelBackend interface {
	// Conflict reports whether any process listens on the SOCKS port. It is for
	// use while no ssh of this program runs.
	Conflict() (bool, error)
	Start() (sshProcess, error)
}

// sshProcess is one started ssh. Stop, Check and ExternalIP may take long.
type sshProcess interface {
	Events() <-chan tunnel.Event
	DebugTail() []string
	Answer(prompt *tunnel.Prompt, answer string)
	// Conflict reports whether a process other than this one listens on the port.
	Conflict() (bool, error)
	Check(context.Context) error
	ExternalIP(context.Context) (netip.Addr, error)
	Stop()
}

type realTunnel struct{ *tunnel.Tunnel }

func (t realTunnel) Conflict() (bool, error) { return t.Tunnel.Conflict(nil) }

func (t realTunnel) Start() (sshProcess, error) {
	process, err := t.Tunnel.Start()
	if err != nil {
		return nil, err
	}
	return realProcess{process, t.Tunnel}, nil
}

type realProcess struct {
	*tunnel.Process
	tunnel *tunnel.Tunnel
}

func (p realProcess) Answer(prompt *tunnel.Prompt, answer string) { prompt.Answer(answer) }
func (p realProcess) Conflict() (bool, error)                     { return p.tunnel.Conflict(p.Process) }
func (p realProcess) Check(ctx context.Context) error             { return p.tunnel.Check(ctx, p.Process) }

func (p realProcess) ExternalIP(ctx context.Context) (netip.Addr, error) {
	return p.tunnel.ExternalIP(ctx, p.Process)
}
