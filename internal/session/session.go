// Package session owns the connection: which interface is active, whether the
// VPN and the tunnel work, how both recover, and the event log.
//
// One goroutine, run, owns all state. Slow calls run in goroutines of their own
// and hand their results back to it. After every event run calls reconcile,
// which starts whatever the state now calls for.
//
// Log messages are user-facing and therefore Ukrainian.
package session

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"vpn-panel/internal/tunnel"
	"vpn-panel/internal/wireguard"
)

const (
	conflictInterval = 5 * time.Second
	factsInterval    = 5 * time.Second
	sampleInterval   = time.Second
	// failuresToConfirm is how many consecutive checks must fail after a success.
	failuresToConfirm = 3
)

// Session controls the VPN and the tunnel. Its methods are safe for concurrent use.
type Session struct {
	wg     vpnBackend
	tunnel tunnelBackend

	// inbox carries commands and results to run, which executes them.
	inbox   chan func()
	updates chan struct{}
	// done is closed after result is set.
	done   chan struct{}
	result Result

	mu    sync.Mutex
	state State

	// The fields below belong to run.
	vpn           vpnPart
	socks         socksPart
	vpnConflict   conflict
	vpnConflicts  []Interface
	socksConflict conflict
	entries       []Entry
	closing       bool
	helperLost    bool
	helperClosing bool
	finished      bool
}

// Result tells how the session ended.
type Result struct {
	// Err is nil if everything was closed. It wraps wireguard.ErrHelperLost if
	// the privileged helper ended by itself.
	Err error
	// LeftUp is the own interface that is known to be still up, if any.
	LeftUp Interface
	// PossiblyLeftUp is an interface that is up and can come from an activation
	// during which the helper was lost, or from another process.
	PossiblyLeftUp Interface
}

// Start begins to bring up the first managed interface and the tunnel. The
// session takes over client and closes it.
func Start(client *wireguard.Client, t *tunnel.Tunnel) *Session {
	return start(client, realTunnel{t})
}

func start(wg vpnBackend, t tunnelBackend) *Session {
	s := &Session{
		wg:      wg,
		tunnel:  t,
		inbox:   make(chan func()),
		updates: make(chan struct{}, 1),
		done:    make(chan struct{}),
		vpn:     newVPNPart(wg.Managed()),
		socks:   newSocksPart(),
	}
	s.logUnused()
	s.state = s.snapshot()
	go s.run()
	return s
}

// State returns the latest snapshot.
func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// Updates receives a value after State has changed. Changes that nobody has
// received yet are merged into one value.
func (s *Session) Updates() <-chan struct{} { return s.updates }

// Switch requests a manual switch to the given interface.
func (s *Session) Switch(target Interface) { s.post(func() { s.requestSwitch(target) }) }

// Restart requests a manual restart of the tunnel.
func (s *Session) Restart() { s.post(s.requestRestart) }

// AnswerPrompt answers an open prompt; a prompt that has closed is ignored.
func (s *Session) AnswerPrompt(id int, answer string) {
	s.post(func() { s.answerPrompt(id, answer) })
}

// CancelPrompt cancels an open prompt and with it the start of the tunnel.
func (s *Session) CancelPrompt(id int) { s.post(func() { s.cancelPrompt(id) }) }

// Done is closed when the session has ended, by Close or because the
// privileged helper was lost. Close returns the result in both cases.
func (s *Session) Done() <-chan struct{} { return s.done }

// Close stops the tunnel, then brings the own interface down, and waits for both.
func (s *Session) Close() Result {
	s.post(s.beginClosing)
	<-s.done
	return s.result
}

// post makes run execute f, unless the session has ended.
func (s *Session) post(f func()) {
	select {
	case s.inbox <- f:
	case <-s.done:
	}
}

func (s *Session) run() {
	defer close(s.done)
	conflicts := time.NewTicker(conflictInterval)
	defer conflicts.Stop()
	facts := time.NewTicker(factsInterval)
	defer facts.Stop()
	samples := time.NewTicker(sampleInterval)
	defer samples.Stop()
	helperDone := s.wg.Done()

	s.vpn.retry.makeDue(false)
	s.observeConflicts()
	for {
		s.reconcile()
		s.publish()
		if s.finished {
			return
		}
		select {
		case f := <-s.inbox:
			f()
		case <-helperDone:
			helperDone = nil
			s.loseHelper()
		case <-conflicts.C:
			s.observeConflicts()
		case <-facts.C:
			s.refreshFacts()
		case <-samples.C:
			s.sampleLink()

		case <-s.vpn.checkAt.timer.C:
			s.vpn.checkAt.clear()
			s.checkVPN()
		case <-s.vpn.deadline.timer.C:
			s.vpn.deadline.clear()
			s.missFirstVPNCheck()
		case <-s.vpn.retry.countdown.timer.C:
			s.vpn.retry.expire()

		case <-s.socks.checkAt.timer.C:
			s.socks.checkAt.clear()
			s.checkSOCKS()
		case <-s.socks.externalIPAt.timer.C:
			s.socks.externalIPAt.clear()
			s.lookUpExternalIP()
		case <-s.socks.deadline.timer.C:
			s.socks.deadline.clear()
			s.missFirstSOCKSCheck()
		case <-s.socks.retry.countdown.timer.C:
			s.socks.retry.expire()
		}
	}
}

func (s *Session) publish() {
	state := s.snapshot()
	s.mu.Lock()
	s.state = state
	s.mu.Unlock()
	select {
	case s.updates <- struct{}{}:
	default:
	}
}

// reconcile starts the work that the state calls for and that nothing blocks.
// A switch goes before the tunnel, because the tunnel depends on its outcome.
func (s *Session) reconcile() {
	switch {
	case s.closing:
		s.continueClosing()
	case s.vpn.activation != nil:
	case s.switchReady():
		if s.socks.process != nil {
			s.stopSSH()
		} else {
			s.activate()
		}
	default:
		s.reconcileTunnel()
	}
}

func (s *Session) beginClosing() {
	if s.closing {
		return
	}
	s.closing = true
	s.log(SourceTUI, LevelInfo, "Завершення роботи")
	s.vpn.retry.cancel()
	s.socks.retry.cancel()
	s.vpn.stopObserving()
	s.vpn.deadline.clear()
}

func (s *Session) loseHelper() {
	if s.closing {
		return // Closing the helper reports the loss.
	}
	s.helperLost = true
	s.log(SourceWG, LevelError, wireguard.ErrHelperLost.Error())
	s.beginClosing()
}

// continueClosing stops ssh first and closes the helper once ssh has ended.
func (s *Session) continueClosing() {
	if s.socks.process != nil {
		s.stopSSH()
		return
	}
	if s.helperClosing {
		return
	}
	s.helperClosing = true
	go func() {
		err := s.wg.Close()
		s.post(func() { s.finish(err) })
	}()
}

func (s *Session) finish(err error) {
	if s.helperLost && !errors.Is(err, wireguard.ErrHelperLost) {
		// The helper was terminated but still reported its cleanup.
		if err == nil {
			err = wireguard.ErrHelperLost
		} else {
			err = fmt.Errorf("%w: %w", wireguard.ErrHelperLost, err)
		}
	}
	s.result.Err = err
	if down, ok := errors.AsType[*wireguard.DownError](err); ok {
		s.result.LeftUp = down.Interface
	} else if link, up := s.wg.Active(); up {
		s.result.LeftUp = link.Name
	} else if name, possible := s.wg.PossiblyLeftUp(); possible {
		s.result.PossiblyLeftUp = name
	}
	s.finished = true
}
