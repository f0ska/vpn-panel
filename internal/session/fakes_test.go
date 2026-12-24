package session

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vpn-panel/internal/tunnel"
	"vpn-panel/internal/wireguard"
)

// WG0 and WG1 are the managed interfaces unless a test changes them.
const (
	WG0 Interface = "wg0"
	WG1 Interface = "wg1"
	WG2 Interface = "wg2"
)

// upTime is how long every simulated activation takes.
const upTime = time.Second

var errCheck = errors.New("no answer")

// world simulates the helper, the interfaces, ssh and the SOCKS port. Its
// journal records what the session did to them and when.
type world struct {
	*testing.T
	s       *Session
	started time.Time

	managed, unused []Interface

	mu      sync.Mutex
	journal []string

	own     *wireguard.Link
	index   int
	foreign []Interface
	upFails map[Interface]bool
	downErr bool
	// downTime is how long a failing wg-quick down takes.
	downTime time.Duration
	// possible is what the helper possibly left up.
	possible Interface
	vpnDead  map[Interface]bool
	counters wireguard.Counters
	closeErr error
	lost     chan struct{}

	portTaken  bool
	socksDead  bool
	externalIP string
	startFails bool
	ssh        *fakeSSH
}

// simulate runs a test in simulated time. prepare changes the world before the
// session starts.
func simulate(t *testing.T, prepare func(*world), body func(*world)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		w := &world{T: t, started: time.Now(), managed: []Interface{WG0, WG1}, upFails: map[Interface]bool{},
			vpnDead: map[Interface]bool{}, lost: make(chan struct{}), externalIP: "198.51.100.7"}
		if prepare != nil {
			prepare(w)
		}
		w.s = start(fakeWG{w}, fakeTunnel{w})
		defer w.s.Close()
		body(w)
	})
}

// at advances the time to the given moment since the start and waits until the
// session has handled everything up to it.
func (w *world) at(seconds float64) {
	w.Helper()
	d := time.Duration(seconds*float64(time.Second)) - time.Since(w.started)
	if d < 0 {
		w.Fatalf("time %v s has passed", seconds)
	}
	time.Sleep(d)
	synctest.Wait()
}

func (w *world) change(f func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f()
}

func (w *world) press(target Interface) {
	w.s.Switch(target)
	synctest.Wait()
}

func (w *world) pressR() {
	w.s.Restart()
	synctest.Wait()
}

func (w *world) record(what string) {
	w.journal = append(w.journal, fmt.Sprintf("%g %s", time.Since(w.started).Seconds(), what))
}

// expect compares the journal since the previous call.
func (w *world) expect(want ...string) {
	w.Helper()
	synctest.Wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.Equal(w.journal, want) {
		w.Fatalf("at %v:\n got %q\nwant %q\n%s", time.Since(w.started), w.journal, want, w.logText())
	}
	w.journal = nil
}

func (w *world) logText() string {
	var text strings.Builder
	for _, entry := range w.s.State().Log {
		fmt.Fprintf(&text, "%g %s %s %s\n", entry.Time.Sub(w.started).Seconds(), entry.Source, entry.Level, entry.Message)
	}
	return text.String()
}

// expectCountdowns checks when the next attempts are due; -1 means no countdown.
func (w *world) expectCountdowns(vpn, socks float64) {
	w.Helper()
	synctest.Wait()
	moment := func(at time.Time) float64 {
		if at.IsZero() {
			return -1
		}
		return at.Sub(w.started).Seconds()
	}
	state := w.s.State()
	if gotVPN, gotSOCKS := moment(state.VPNRetryAt), moment(state.TunnelRetryAt); gotVPN != vpn || gotSOCKS != socks {
		w.Fatalf("at %v: countdowns end at %v and %v, want %v and %v\n%s",
			time.Since(w.started), gotVPN, gotSOCKS, vpn, socks, w.logText())
	}
}

func (w *world) expectStatus(vpn VPNStatus, socks TunnelStatus) {
	w.Helper()
	synctest.Wait()
	if state := w.s.State(); state.VPN != vpn || state.Tunnel != socks {
		w.Fatalf("at %v: status %v, %v, want %v, %v\n%s",
			time.Since(w.started), state.VPN, state.Tunnel, vpn, socks, w.logText())
	}
}

type fakeWG struct{ w *world }

func (f fakeWG) Managed() []Interface { return f.w.managed }
func (f fakeWG) Unused() []Interface  { return f.w.unused }

func (f fakeWG) Activate(name Interface) ([]string, error) {
	w := f.w
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.foreign) > 0 {
		w.record("refused " + string(name))
		return nil, &wireguard.ConflictError{Interface: w.foreign[0]}
	}
	w.record("up " + string(name))
	if w.ssh != nil {
		w.Error("activation while ssh runs")
	}
	if w.own != nil && w.downErr {
		w.mu.Unlock()
		time.Sleep(w.downTime)
		w.mu.Lock()
		return nil, &wireguard.DownError{Interface: w.own.Name, Reason: "busy"}
	}
	w.own = nil
	w.mu.Unlock()
	time.Sleep(upTime)
	w.mu.Lock()
	if w.upFails[name] {
		return nil, &wireguard.UpError{Interface: name, Reason: "bad"}
	}
	w.index++
	w.own = &wireguard.Link{Name: name, Index: w.index}
	return nil, nil
}

func (f fakeWG) Active() (wireguard.Link, bool) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	if f.w.own == nil {
		return wireguard.Link{}, false
	}
	return *f.w.own, true
}

func (f fakeWG) PossiblyLeftUp() (Interface, bool) { return f.w.possible, f.w.possible != "" }

func (f fakeWG) Conflicts() ([]Interface, error) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	return slices.Clone(f.w.foreign), nil
}

func (f fakeWG) CheckVPN(context.Context) (time.Duration, error) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	if f.w.own == nil || f.w.vpnDead[f.w.own.Name] {
		return 0, errCheck
	}
	return 20 * time.Millisecond, nil
}

func (f fakeWG) Peer(context.Context) (wireguard.Peer, error) {
	return wireguard.Peer{Endpoint: "203.0.113.42:51820"}, nil
}

func (f fakeWG) DNS(context.Context) (wireguard.DNS, error) {
	return wireguard.DNS{Servers: []string{"192.0.2.1"}}, nil
}

func (f fakeWG) Addresses() ([]string, error) { return []string{"192.0.2.224/32"}, nil }

func (f fakeWG) Counters() (wireguard.Counters, error) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	return f.w.counters, nil
}

func (f fakeWG) Done() <-chan struct{} { return f.w.lost }

func (f fakeWG) Close() error {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	f.w.record("close helper")
	if f.w.closeErr == nil {
		f.w.own = nil
	}
	return f.w.closeErr
}

type fakeTunnel struct{ w *world }

func (f fakeTunnel) Conflict() (bool, error) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	return f.w.portTaken, nil
}

func (f fakeTunnel) Start() (sshProcess, error) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	f.w.record("ssh")
	if f.w.ssh != nil {
		f.w.Error("second ssh")
	}
	if f.w.startFails {
		return nil, errors.New("no ssh")
	}
	f.w.ssh = &fakeSSH{w: f.w, events: make(chan tunnel.Event, 16)}
	return f.w.ssh, nil
}

type fakeSSH struct {
	w       *world
	events  chan tunnel.Event
	answers []string
}

func (p *fakeSSH) Events() <-chan tunnel.Event { return p.events }
func (p *fakeSSH) DebugTail() []string         { return []string{"debug1: last"} }

func (p *fakeSSH) Answer(_ *tunnel.Prompt, answer string) {
	p.w.mu.Lock()
	defer p.w.mu.Unlock()
	p.answers = append(p.answers, answer)
}

func (p *fakeSSH) Conflict() (bool, error) { return fakeTunnel{p.w}.Conflict() }

func (p *fakeSSH) Check(context.Context) error {
	p.w.mu.Lock()
	defer p.w.mu.Unlock()
	if p.w.portTaken {
		return tunnel.ErrPortConflict
	}
	if p.w.socksDead {
		return errCheck
	}
	return nil
}

func (p *fakeSSH) ExternalIP(context.Context) (netip.Addr, error) {
	p.w.mu.Lock()
	defer p.w.mu.Unlock()
	return netip.ParseAddr(p.w.externalIP)
}

// stopTime is how long the simulated ssh takes to end.
const stopTime = 100 * time.Millisecond

func (p *fakeSSH) Stop() {
	p.w.change(func() { p.w.record("stop ssh") })
	time.Sleep(stopTime)
	p.end(nil)
}

func (p *fakeSSH) end(err error) {
	p.w.change(func() {
		if p.w.ssh == p {
			p.w.ssh = nil
			p.events <- tunnel.Exited{Err: err}
			close(p.events)
		}
	})
}

// crash ends the running ssh without a request.
func (w *world) crash() {
	w.Helper()
	w.mu.Lock()
	ssh := w.ssh
	w.mu.Unlock()
	if ssh == nil {
		w.Fatalf("no ssh runs\n%s", w.logText())
	}
	ssh.end(errors.New("exit status 255"))
	synctest.Wait()
}
