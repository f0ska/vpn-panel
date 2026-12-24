package session

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"vpn-panel/internal/tunnel"
)

const (
	socksCheckInterval = 10 * time.Second
	socksFirstSuccess  = 30 * time.Second
	socksRetryInitial  = time.Second
	socksRetryLimit    = 30 * time.Second

	externalIPInterval = 10 * time.Minute
	externalIPRetry    = time.Minute
)

// socksPart is the tunnel side of the session. Without a process, a countdown,
// a cancellation or a conflict, ssh starts as soon as the VPN works.
type socksPart struct {
	process *process
	retry   retry
	// manual means that the next start does not wait for the countdown.
	manual bool
	// cancelled holds the tunnel back after a cancelled prompt.
	cancelled bool

	check    CheckStatus
	checkAt  alarm
	deadline alarm
	// externalIPAt is when the external address is looked up again.
	externalIPAt alarm
	// remaining is what is left of the first-success time while prompts are open.
	remaining time.Duration

	prompts    []openPrompt
	lastPrompt int
}

// process is the current ssh, from its start until its last event.
type process struct {
	sshProcess
	ctx    context.Context
	cancel context.CancelFunc
	attempt
	// working means that a check has passed.
	working    bool
	stopping   bool
	failures   int
	checkError error
	// externalIP is invalid while it is unknown.
	externalIP       netip.Addr
	externalIPFailed bool
}

type openPrompt struct {
	Prompt
	source *tunnel.Prompt
}

func newSocksPart() socksPart {
	return socksPart{
		retry:    newRetry(socksRetryInitial, socksRetryLimit),
		checkAt:  newAlarm(),
		deadline: newAlarm(),

		externalIPAt: newAlarm(),
	}
}

func (s *Session) tunnelStatus() TunnelStatus {
	p := s.socks.process
	switch {
	case !s.vpn.working():
		return TunnelWaitingVPN
	case p != nil && p.stopping:
		return TunnelStopping
	case p != nil && p.working:
		return TunnelWorking
	case p != nil:
		return TunnelStarting
	case s.socks.cancelled:
		return TunnelCancelled
	case s.socksConflict.present:
		return TunnelBlocked
	case s.socks.retry.countdown.isSet() && !s.socks.manual:
		return TunnelFailed
	}
	return TunnelStarting
}

// continueWithTunnel lets a switch operation go on with ssh once the VPN works.
func (s *Session) continueWithTunnel(manual bool) {
	s.socks.cancelled = false
	s.socks.manual = s.socks.manual || manual
}

func (s *Session) requestRestart() {
	if s.closing || !s.vpn.working() {
		return
	}
	s.log(SourceSOCKS, LevelInfo, "Перезапуск тунелю")
	s.socks.cancelled = false
	s.socks.manual = true
}

func (s *Session) reconcileTunnel() {
	t := &s.socks
	if p := t.process; p != nil {
		switch {
		case p.stopping:
		case s.socksConflict.present || s.interfaceTaken():
			s.requeueTunnel(p.attempt)
			s.stopSSH()
		case t.manual:
			s.stopSSH()
		}
		return
	}
	if !s.vpn.working() || t.cancelled || s.socksConflict.present || s.interfaceTaken() {
		return
	}
	if t.countdownBlocks() {
		return
	}
	s.startSSH()
}

func (t *socksPart) countdownBlocks() bool { return t.retry.countdown.isSet() && !t.manual }

// interfaceTaken reports a VPN conflict without an own interface up. The VPN
// checks notice the missing interface only later.
func (s *Session) interfaceTaken() bool {
	if !s.vpnConflict.present {
		return false
	}
	_, up := s.wg.Active()
	return !up
}

// requeueTunnel makes a start that a conflict prevented or undid due again.
func (s *Session) requeueTunnel(a attempt) {
	switch {
	case a.manual:
		s.socks.manual = true
	case a.waited:
		s.socks.retry.makeDue(true)
	}
}

func (s *Session) startSSH() {
	t := &s.socks
	s.observeSOCKSConflict()
	if s.socksConflict.present {
		return
	}
	next := attempt{manual: true}
	if !t.manual {
		next = t.retry.take()
	}
	t.manual = false
	t.check = CheckPending

	started, err := s.tunnel.Start()
	switch {
	case errors.Is(err, tunnel.ErrPortConflict):
		s.requeueTunnel(next)
		s.beginSOCKSConflict()
		return
	case err != nil:
		s.failTunnel(next, err.Error())
		// An automatic attempt can be due already.
		s.reconcileTunnel()
		return
	}
	s.log(SourceSOCKS, LevelInfo, "Запуск тунелю")
	p := &process{sshProcess: started, attempt: next}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	t.process = p
	t.deadline.set(socksFirstSuccess)
	go func() {
		for event := range p.Events() {
			s.post(func() { s.handleSSH(p, event) })
		}
	}()
	s.checkSOCKS()
}

// stopSSH requests the end of ssh; the Exited event completes it.
func (s *Session) stopSSH() {
	p := s.socks.process
	if p.stopping {
		return
	}
	p.stopping = true
	s.releaseSSH()
	go p.Stop()
}

// releaseSSH ends the checks and prompts of the current ssh.
func (s *Session) releaseSSH() {
	s.socks.process.cancel()
	s.socks.checkAt.clear()
	s.socks.deadline.clear()
	s.socks.externalIPAt.clear()
	s.socks.prompts = nil
	s.socks.check = CheckPending
}

func (s *Session) handleSSH(p *process, event tunnel.Event) {
	switch event := event.(type) {
	case tunnel.LogLine:
		s.log(SourceSOCKS, LevelInfo, string(event))
	case tunnel.PromptOpened:
		if !p.stopping {
			s.openPrompt(event.Prompt)
		}
	case tunnel.PromptClosed:
		s.closePrompt(event.Prompt)
	case tunnel.Exited:
		s.sshExited(p, event.Err)
	}
}

func (s *Session) sshExited(p *process, err error) {
	if p.stopping {
		// stopSSH has released it. The check result is that of the failure, if any.
		s.socks.process = nil
		return
	}
	s.releaseSSH()
	s.socks.process = nil
	reason := "ssh завершився"
	if err != nil {
		reason += ": " + err.Error()
	}
	s.logDebugTail(p)
	s.observeSOCKSConflict()
	if s.socksConflict.present {
		s.log(SourceSOCKS, LevelWarn, reason)
		s.requeueTunnel(p.attempt)
		return
	}
	s.failTunnel(p.attempt, reason)
}

func (s *Session) logDebugTail(p *process) {
	for _, line := range p.DebugTail() {
		s.log(SourceSOCKS, LevelInfo, line)
	}
}

func (s *Session) checkSOCKS() {
	p := s.socks.process
	if p == nil || p.stopping {
		return
	}
	started := time.Now()
	go func() {
		err := p.Check(p.ctx)
		s.post(func() {
			if s.socks.process == p && !p.stopping {
				s.socksChecked(p, started, err)
			}
		})
	}()
}

func (s *Session) socksChecked(p *process, started time.Time, err error) {
	t := &s.socks
	switch {
	case err == nil:
		if !p.working {
			s.log(SourceSOCKS, LevelInfo, fmt.Sprintf("Тунель *:%d доступний", tunnel.Port))
			s.lookUpExternalIP()
		}
		p.working, p.failures, p.attempt = true, 0, attempt{}
		t.check = CheckPassed
		t.deadline.clear()
		t.retry.succeed()
	case errors.Is(err, tunnel.ErrPortConflict):
		s.beginSOCKSConflict() // reconcile stops ssh.
		return
	case !p.working:
		p.checkError = err
	default:
		p.failures++
		t.check = CheckFailed
		s.log(SourceSOCKS, LevelWarn, fmt.Sprintf("Перевірка тунелю не пройшла (%d/%d): %v",
			p.failures, failuresToConfirm, err))
		if p.failures == failuresToConfirm {
			s.stopSSH()
			s.failTunnel(p.attempt, "тунель не відповідає")
			return
		}
	}
	interval := socksCheckInterval
	if !p.working {
		interval = firstCheckInterval
	}
	t.checkAt.set(interval - time.Since(started))
}

// lookUpExternalIP refreshes the external address of the current ssh. It only
// informs: its failure says nothing about the tunnel.
func (s *Session) lookUpExternalIP() {
	p := s.socks.process
	go func() {
		address, err := p.ExternalIP(p.ctx)
		s.post(func() {
			if s.socks.process == p && !p.stopping {
				s.externalIPLookedUp(p, address, err)
			}
		})
	}()
}

func (s *Session) externalIPLookedUp(p *process, address netip.Addr, err error) {
	interval := externalIPInterval
	if err != nil {
		interval = externalIPRetry
		if !p.externalIPFailed {
			s.log(SourceSOCKS, LevelWarn, fmt.Sprintf("Не вдалося дізнатися зовнішню IP: %v", err))
		}
	}
	p.externalIP, p.externalIPFailed = address, err != nil
	s.socks.externalIPAt.set(interval)
}

func (s *Session) missFirstSOCKSCheck() {
	p := s.socks.process
	if p == nil || p.stopping || p.working {
		return
	}
	reason := "тунель не запрацював вчасно"
	if p.checkError != nil {
		reason += ": " + p.checkError.Error()
	}
	s.logDebugTail(p)
	s.stopSSH()
	s.failTunnel(p.attempt, reason)
}

// failTunnel records a failure and schedules the restart. Without a working
// VPN nothing is scheduled: the tunnel starts once the VPN works.
func (s *Session) failTunnel(failed attempt, reason string) {
	t := &s.socks
	s.log(SourceSOCKS, LevelError, "Відмова тунелю: "+reason)
	t.check = CheckFailed
	if !s.vpn.working() {
		return
	}
	t.retry.attemptFailed(failed)
	if !t.retry.pending() {
		t.retry.countdown.set(t.retry.delay)
		s.log(SourceSOCKS, LevelInfo, fmt.Sprintf("Наступна спроба тунелю через %d с",
			int(t.retry.delay.Seconds())))
	}
}

func (s *Session) openPrompt(source *tunnel.Prompt) {
	t := &s.socks
	if t.deadline.isSet() {
		t.remaining = time.Until(t.deadline.at)
		t.deadline.clear()
	}
	t.lastPrompt++
	t.prompts = append(t.prompts, openPrompt{
		Prompt: Prompt{ID: t.lastPrompt, Text: source.Text, Notice: source.Notice},
		source: source,
	})
	s.log(SourceSOCKS, LevelInfo, "ssh очікує на дію користувача")
}

// closePrompt continues the first-success time after the last open prompt.
func (s *Session) closePrompt(source *tunnel.Prompt) {
	t := &s.socks
	index := slices.IndexFunc(t.prompts, func(p openPrompt) bool { return p.source == source })
	if index < 0 {
		return
	}
	t.prompts = slices.Delete(t.prompts, index, index+1)
	if len(t.prompts) == 0 && !t.process.working {
		t.deadline.set(t.remaining)
	}
}

func (s *Session) findPrompt(id int) *openPrompt {
	for i := range s.socks.prompts {
		if s.socks.prompts[i].ID == id {
			return &s.socks.prompts[i]
		}
	}
	return nil
}

func (s *Session) answerPrompt(id int, answer string) {
	prompt := s.findPrompt(id)
	if prompt == nil || prompt.Notice {
		return
	}
	source := prompt.source
	s.socks.process.Answer(source, answer)
	s.closePrompt(source)
}

func (s *Session) cancelPrompt(id int) {
	if s.findPrompt(id) == nil {
		return
	}
	s.log(SourceSOCKS, LevelWarn, "Запит ssh скасовано, тунель зупинено")
	s.socks.cancelled = true
	s.socks.manual = false
	s.socks.retry.cancel()
	s.stopSSH()
}
