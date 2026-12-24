package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"vpn-panel/internal/wireguard"
)

const (
	vpnCheckInterval   = 5 * time.Second
	firstCheckInterval = time.Second
	vpnFirstSuccess    = 15 * time.Second
	vpnRetryInitial    = 5 * time.Second
	vpnRetryLimit      = 60 * time.Second
	factsTimeout       = 4 * time.Second
)

// vpnPart is the WireGuard side of the session.
type vpnPart struct {
	// managed holds the interfaces to use, at least one; it never changes.
	managed []Interface
	// active is the own interface that is up. status describes it, or the last
	// attempt if there is none; it is never VPNActivating.
	active Interface
	status VPNStatus
	// linkGone means that the link of active no longer exists or was replaced by
	// another process. The checks still have to confirm the failure.
	linkGone bool
	// activation is set while the helper runs one. The other fields then still
	// describe the time before it.
	activation *activation
	// requested is the manual switch that must start next.
	requested Interface
	// attempt is set from an activation to its first successful check or failure.
	attempt *attempt
	retry   retry

	// failed holds the interfaces that failed since the last successful check,
	// lastFailed the latest of them.
	failed     map[Interface]bool
	lastFailed Interface

	// observation covers the checks and facts of one interface activation;
	// results of an earlier one are discarded.
	observation *observation
	checkAt     alarm
	deadline    alarm
	// succeeded means that a check has passed since the activation.
	succeeded  bool
	failures   int
	checkError error

	sessionStart time.Time
	ping         time.Duration
	facts        facts
	traffic      trafficHistory
}

type activation struct {
	target Interface
	attempt
}

type observation struct {
	ctx          context.Context
	cancel       context.CancelFunc
	factsRunning bool
}

type facts struct {
	peer      wireguard.Peer
	addresses []string
	dns       *DNS
	dnsError  string
}

func newVPNPart(managed []Interface) vpnPart {
	return vpnPart{
		managed:  managed,
		retry:    newRetry(vpnRetryInitial, vpnRetryLimit),
		failed:   map[Interface]bool{},
		checkAt:  newAlarm(),
		deadline: newAlarm(),
	}
}

func (s *Session) logUnused() {
	unused := s.wg.Unused()
	if len(unused) == 0 {
		return
	}
	names := make([]string, len(unused))
	for i, name := range unused {
		names[i] = string(name)
	}
	s.log(SourceWG, LevelWarn, fmt.Sprintf("Конфігурації понад ліміт (%d) не використовуються: %s",
		len(s.vpn.managed), strings.Join(names, ", ")))
}

// working reports whether the tunnel may start.
func (v *vpnPart) working() bool { return v.activation == nil && v.status == VPNWorking }

func (v *vpnPart) stopObserving() {
	if v.observation != nil {
		v.observation.cancel()
		v.observation = nil
	}
	v.checkAt.clear()
}

// automaticTarget is the next interface in circular order after the last failed
// or else the active one. Those that have not failed go first.
func (v *vpnPart) automaticTarget() Interface {
	previous := v.lastFailed
	if previous == "" {
		previous = v.active
	}
	// Without a previous interface the index is -1 and the first one is next.
	next := slices.Index(v.managed, previous) + 1
	for i := range v.managed {
		if name := v.managed[(next+i)%len(v.managed)]; !v.failed[name] {
			return name
		}
	}
	return v.managed[next%len(v.managed)]
}

// allFailed reports whether every interface failed since the last successful check.
func (v *vpnPart) allFailed() bool {
	return !slices.ContainsFunc(v.managed, func(name Interface) bool { return !v.failed[name] })
}

func (s *Session) requestSwitch(target Interface) {
	v := &s.vpn
	switch {
	case s.closing:
	case v.activation != nil:
		v.requested = target
	case target == v.active && v.status != VPNFailed:
		v.requested = ""
	default:
		v.requested = target
	}
}

// switchReady reports whether a switch must start now. A manual switch goes
// before an automatic one, which stays due.
func (s *Session) switchReady() bool {
	v := &s.vpn
	automatic := v.retry.due && v.attempt == nil
	if v.requested == "" && !automatic {
		return false
	}
	if !s.vpnConflict.present {
		s.observeVPNConflict()
	}
	if !s.vpnConflict.present {
		return true
	}
	return false
}

func (s *Session) activate() {
	v := &s.vpn
	next := &activation{target: v.requested, attempt: attempt{manual: true}}
	if v.requested == "" {
		next = &activation{target: v.automaticTarget(), attempt: v.retry.take()}
	}
	v.requested = ""
	v.activation = next
	v.stopObserving()
	v.deadline.clear()
	if v.active != "" && v.active != next.target {
		s.log(SourceWG, LevelInfo, fmt.Sprintf("Перемикання %s → %s", v.active, next.target))
	} else {
		s.log(SourceWG, LevelInfo, fmt.Sprintf("Піднімання %s", next.target))
	}
	go func() {
		warnings, err := s.wg.Activate(next.target)
		s.post(func() { s.activated(next, warnings, err) })
	}()
}

func (s *Session) activated(done *activation, warnings []string, err error) {
	v := &s.vpn
	pressed := v.requested
	v.requested = ""
	v.activation = nil
	for _, warning := range warnings {
		s.log(SourceWG, LevelWarn, warning)
	}
	if s.closing {
		return
	}
	if errors.Is(err, wireguard.ErrHelperLost) {
		s.loseHelper()
		return
	}

	conflict, isConflict := errors.AsType[*wireguard.ConflictError](err)
	_, isUpFailure := errors.AsType[*wireguard.UpError](err)
	switch {
	case err == nil:
		s.log(SourceWG, LevelInfo, fmt.Sprintf("Інтерфейс %s піднято", done.target))
		s.beginSession(done.target)
		v.status = VPNConfirming
		v.attempt = &done.attempt
		v.deadline.set(vpnFirstSuccess)
		s.continueWithTunnel(done.manual)
	case isConflict:
		s.beginVPNConflict([]Interface{conflict.Interface})
		if done.manual {
			v.requested = done.target
		} else {
			v.retry.makeDue(done.waited)
		}
		s.resumePrevious()
	case isUpFailure:
		if link, up := s.wg.Active(); up {
			// wg-quick failed and the link could not be removed.
			s.beginSession(link.Name)
		} else {
			s.endSession()
		}
		s.failVPN(done.target, done.attempt, err.Error())
	default:
		// The old interface could not be brought down, or nothing was tried.
		s.log(SourceWG, LevelError, err.Error())
		s.resumePrevious()
		v.attempt = nil
		v.retry.attemptFailed(done.attempt)
		if !v.retry.pending() {
			s.beginVPNCountdown()
		}
		s.continueWithTunnel(done.manual)
	}
	if pressed != "" {
		s.requestSwitch(pressed)
	}
}

// resumePrevious continues with the interface that was up before an activation
// that did not replace it, or records that the activation removed it.
func (s *Session) resumePrevious() {
	v := &s.vpn
	if link, up := s.wg.Active(); !up || link.Name != v.active {
		s.endSession()
		v.attempt = nil
		if v.status != VPNFailed {
			v.status = VPNDown
		}
		return
	}
	if v.status == VPNConfirming {
		v.deadline.set(vpnFirstSuccess - time.Since(v.sessionStart))
	}
	s.beginObservation()
}

func (s *Session) beginSession(name Interface) {
	s.endSession()
	s.vpn.active = name
	s.vpn.sessionStart = time.Now()
	s.beginObservation()
}

func (s *Session) endSession() {
	v := &s.vpn
	v.stopObserving()
	v.deadline.clear()
	v.active, v.linkGone = "", false
	v.succeeded, v.failures, v.checkError = false, 0, nil
	v.sessionStart, v.ping = time.Time{}, 0
	v.facts, v.traffic = facts{}, trafficHistory{}
}

func (s *Session) beginObservation() {
	s.vpn.stopObserving()
	ctx, cancel := context.WithCancel(context.Background())
	s.vpn.observation = &observation{ctx: ctx, cancel: cancel}
	s.checkVPN()
	s.refreshFacts()
	s.sampleLink()
}

func (s *Session) checkVPN() {
	current := s.vpn.observation
	if current == nil {
		return
	}
	started := time.Now()
	go func() {
		ping, err := s.wg.CheckVPN(current.ctx)
		s.post(func() {
			if s.vpn.observation == current {
				s.vpnChecked(started, ping, err)
			}
		})
	}()
}

func (s *Session) vpnChecked(started time.Time, ping time.Duration, err error) {
	v := &s.vpn
	if err == nil {
		s.vpnCheckPassed(ping)
	} else {
		v.ping, v.checkError = 0, err
		if v.status == VPNWorking {
			v.failures++
			s.log(SourceWG, LevelWarn, fmt.Sprintf("Перевірка VPN не пройшла (%d/%d): %v",
				v.failures, failuresToConfirm, err))
			if v.failures == failuresToConfirm {
				s.failVPN(v.active, attempt{}, "VPN не відповідає")
			}
		}
	}
	interval := vpnCheckInterval
	if !v.succeeded {
		interval = firstCheckInterval
	}
	v.checkAt.set(interval - time.Since(started))
}

func (s *Session) vpnCheckPassed(ping time.Duration) {
	v := &s.vpn
	if v.status != VPNWorking {
		s.log(SourceWG, LevelInfo, fmt.Sprintf("Перевірка доступності %s успішна", v.active))
		s.refreshFacts() // The first handshake has just taken place.
	}
	v.status = VPNWorking
	v.succeeded, v.failures, v.checkError = true, 0, nil
	v.ping = ping
	v.deadline.clear()
	v.attempt = nil
	clear(v.failed)
	v.lastFailed = ""
	v.retry.succeed()
}

func (s *Session) missFirstVPNCheck() {
	if s.vpn.status != VPNConfirming || s.vpn.activation != nil {
		return
	}
	running := attempt{}
	if s.vpn.attempt != nil {
		running = *s.vpn.attempt
	}
	reason := "VPN не запрацював вчасно"
	if s.vpn.checkError != nil {
		reason += ": " + s.vpn.checkError.Error()
	}
	s.failVPN(s.vpn.active, running, reason)
}

// failVPN records the failure of an interface and schedules the next attempt:
// at once while another interface is left to try, otherwise after a countdown.
func (s *Session) failVPN(name Interface, failed attempt, reason string) {
	v := &s.vpn
	s.log(SourceWG, LevelError, fmt.Sprintf("Відмова %s: %s", name, reason))
	v.status = VPNFailed
	v.attempt = nil
	v.failed[name] = true
	v.lastFailed = name
	// The tunnel starts as soon as the VPN works again.
	s.socks.retry.cancel()
	s.socks.manual = false

	v.retry.attemptFailed(failed)
	switch {
	case v.retry.scheduledByCountdown():
	case v.allFailed():
		v.retry.cancel() // An attempt can be due from when some had not failed.
		s.beginVPNCountdown()
	default:
		v.retry.makeDue(false)
	}
}

func (s *Session) beginVPNCountdown() {
	s.vpn.retry.countdown.set(s.vpn.retry.delay)
	s.log(SourceWG, LevelInfo, fmt.Sprintf("Наступна спроба перемикання через %d с",
		int(s.vpn.retry.delay.Seconds())))
}

func (s *Session) refreshFacts() {
	current := s.vpn.observation
	if current == nil || current.factsRunning {
		return
	}
	current.factsRunning = true
	go func() {
		ctx, cancel := context.WithTimeout(current.ctx, factsTimeout)
		defer cancel()
		var read facts
		// A fact that cannot be read stays empty.
		read.peer, _ = s.wg.Peer(ctx)
		read.addresses, _ = s.wg.Addresses()
		if dns, err := s.wg.DNS(ctx); err == nil {
			read.dns = &dns
		} else {
			read.dnsError = err.Error()
		}
		s.post(func() {
			current.factsRunning = false
			if s.vpn.observation == current {
				s.setFacts(read)
			}
		})
	}()
}

func (s *Session) setFacts(read facts) {
	previous := s.vpn.facts
	s.vpn.facts = read
	if read.dns != nil && previous.dns == nil {
		s.log(SourceDNS, LevelInfo, fmt.Sprintf("Правила DNS застосовано для %s", s.vpn.active))
	}
	if read.dnsError != "" && read.dnsError != previous.dnsError {
		s.log(SourceDNS, LevelWarn, read.dnsError)
	}
}

// sampleLink reads what changes from second to second.
func (s *Session) sampleLink() {
	// The link is in flux while the helper replaces it.
	if s.vpn.active == "" || s.vpn.observation == nil {
		return
	}
	_, up := s.wg.Active()
	s.vpn.linkGone = !up
	counters, err := s.wg.Counters()
	s.vpn.traffic.add(time.Now(), counters, err == nil)
}

// trafficHistory turns counter readings into rates, one per second.
type trafficHistory struct {
	// known, at and last describe the latest reading.
	known    bool
	at       time.Time
	last     wireguard.Counters
	rxs, txs []float64
}

func (h *trafficHistory) add(now time.Time, counters wireguard.Counters, known bool) {
	if !h.at.IsZero() {
		elapsed := now.Sub(h.at)
		seconds := int(elapsed.Round(sampleInterval) / sampleInterval)
		if seconds == 0 {
			return // The next reading covers this moment too.
		}
		rx, tx := 0.0, 0.0
		if known && h.known {
			rx = rate(h.last.RX, counters.RX, elapsed.Seconds())
			tx = rate(h.last.TX, counters.TX, elapsed.Seconds())
		}
		// Readings pause during an activation; its seconds get the average.
		for range min(seconds, historyLength) {
			h.push(rx, tx)
		}
	}
	h.known, h.at, h.last = known, now, counters
}

func rate(from, to uint64, seconds float64) float64 {
	if to < from {
		return 0
	}
	return float64(to-from) / seconds
}

func (h *trafficHistory) push(rx, tx float64) {
	if len(h.rxs) == historyLength {
		h.rxs, h.txs = slices.Delete(h.rxs, 0, 1), slices.Delete(h.txs, 0, 1)
	}
	h.rxs, h.txs = append(h.rxs, rx), append(h.txs, tx)
}

func (h *trafficHistory) snapshot() Traffic {
	traffic := Traffic{Known: h.known, RXRates: slices.Clone(h.rxs), TXRates: slices.Clone(h.txs)}
	if h.known {
		traffic.RXTotal, traffic.TXTotal = h.last.RX, h.last.TX
	}
	return traffic
}
