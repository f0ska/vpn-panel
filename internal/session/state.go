package session

import (
	"net/netip"
	"slices"
	"time"

	"vpn-panel/internal/wireguard"
)

// Interface names a WireGuard interface; the empty value means none.
type Interface = wireguard.Interface

const (
	WG0 = wireguard.WG0
	WG1 = wireguard.WG1
)

// DNS is the DNS configuration of the active interface.
type DNS = wireguard.DNS

// VPNStatus is the condition of the WireGuard part.
type VPNStatus int

const (
	// VPNDown means that no own interface is up and none has just failed, for
	// example because a conflict blocks the start.
	VPNDown VPNStatus = iota
	// VPNActivating means that wg-quick runs for State.Target.
	VPNActivating
	// VPNConfirming means that the interface awaits its first successful check.
	VPNConfirming
	VPNWorking
	// VPNFailed can occur with and without an active interface.
	VPNFailed
)

// TunnelStatus is the condition of the SOCKS part.
type TunnelStatus int

const (
	// TunnelWaitingVPN holds whenever the VPN is not working.
	TunnelWaitingVPN TunnelStatus = iota
	// TunnelStarting includes the time ssh waits for a prompt answer.
	TunnelStarting
	TunnelWorking
	TunnelStopping
	// TunnelFailed means that the next automatic attempt awaits its countdown.
	TunnelFailed
	// TunnelBlocked means that the start waits for the end of a port conflict.
	TunnelBlocked
	// TunnelCancelled means that the user cancelled a prompt. Only Restart or a
	// switch starts the tunnel again.
	TunnelCancelled
)

// CheckStatus is the result of the latest SOCKS check.
type CheckStatus int

const (
	CheckPending CheckStatus = iota
	CheckPassed
	CheckFailed
)

// State is an immutable snapshot of everything the interface displays. Zero
// values of facts mean that the fact is unavailable.
type State struct {
	// Active is the own interface that is up.
	Active Interface
	VPN    VPNStatus
	// Target is set while VPN is VPNActivating.
	Target Interface
	// Requested is a manual switch that has not started yet, because of a VPN
	// conflict or a running activation.
	Requested Interface
	// VPNRetryAt is when the next automatic switch is due; zero without a countdown.
	VPNRetryAt time.Time
	// VPNConflicts holds the interfaces raised by other processes.
	VPNConflicts []Interface

	SessionStart    time.Time
	Ping            time.Duration
	Endpoint        string
	LatestHandshake time.Time
	Addresses       []string
	DNS             *DNS
	Traffic         Traffic

	Tunnel     TunnelStatus
	SOCKSCheck CheckStatus
	// ExternalIP is the address other hosts see behind the proxy. It is known at
	// most while Tunnel is TunnelWorking.
	ExternalIP netip.Addr
	// TunnelRetryAt is when the next automatic restart is due; zero without a countdown.
	TunnelRetryAt time.Time
	SOCKSConflict bool
	// Prompt is the question of ssh that awaits an answer, or nil.
	Prompt *Prompt

	// Log holds the retained events, oldest first.
	Log []Entry
	// Closing is set once shutdown has begun.
	Closing bool
}

// Prompt is a question of ssh. ID identifies it in AnswerPrompt and CancelPrompt.
type Prompt struct {
	ID   int
	Text string
	// Notice means that ssh only informs the user and takes no answer.
	Notice bool
}

// historyLength is the number of one-second traffic samples kept.
const historyLength = 60

// Traffic describes the current session.
type Traffic struct {
	// Known tells whether the totals are available.
	Known            bool
	RXTotal, TXTotal uint64
	// RXRates and TXRates hold bytes per second, one value per second, for at
	// most the last minute, oldest first.
	RXRates, TXRates []float64
}

type Source string

const (
	SourceWG    Source = "WG"
	SourceDNS   Source = "DNS"
	SourceSOCKS Source = "SOCKS"
	SourceTUI   Source = "TUI"
)

type Level string

const (
	LevelInfo  Level = "INFO"
	LevelWarn  Level = "WARN"
	LevelError Level = "ERROR"
)

// Entry is one event log line. Message can contain raw text of external commands.
type Entry struct {
	Time    time.Time
	Source  Source
	Level   Level
	Message string
}

// maxEntries bounds the event log.
const maxEntries = 500

func (s *Session) log(source Source, level Level, message string) {
	if len(s.entries) == maxEntries {
		s.entries = slices.Delete(s.entries, 0, 1)
	}
	s.entries = append(s.entries, Entry{time.Now(), source, level, message})
}

func (s *Session) snapshot() State {
	state := State{
		Active:        s.vpn.active,
		VPN:           s.vpn.status,
		Requested:     s.vpn.requested,
		VPNRetryAt:    s.vpn.retry.countdown.at,
		VPNConflicts:  slices.Clone(s.vpnConflicts),
		SessionStart:  s.vpn.sessionStart,
		Ping:          s.vpn.ping,
		Tunnel:        s.tunnelStatus(),
		SOCKSCheck:    s.socks.check,
		TunnelRetryAt: s.socks.retry.countdown.at,
		SOCKSConflict: s.socksConflict.present,
		Log:           slices.Clone(s.entries),
		Closing:       s.closing,

		Endpoint:        s.vpn.facts.peer.Endpoint,
		LatestHandshake: s.vpn.facts.peer.LatestHandshake,
		Addresses:       s.vpn.facts.addresses,
		DNS:             s.vpn.facts.dns,
		Traffic:         s.vpn.traffic.snapshot(),
	}
	if state.Tunnel == TunnelWorking {
		state.ExternalIP = s.socks.process.externalIP
	}
	if s.vpn.linkGone {
		state.Active, state.SessionStart = "", time.Time{}
	}
	if s.vpn.activation != nil {
		state.VPN, state.Target = VPNActivating, s.vpn.activation.target
	}
	if len(s.socks.prompts) > 0 {
		prompt := s.socks.prompts[0].Prompt
		state.Prompt = &prompt
	}
	return state
}
