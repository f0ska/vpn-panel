package wireguard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultUpTimeout = 30 * time.Second
	peerTimeout      = 2 * time.Second
	maxRequest       = 4 << 10
	maxQueued        = 16
)

var (
	errStopping  = errors.New("завершення роботи")
	errUpTimeout = errors.New("перевищено час очікування")
)

// RunHelper is the entry point of the privileged helper process. It manages the
// interfaces configured in the given directory, which it reads once. It serves
// requests from stdin until stdin ends or a termination signal arrives, then
// brings its own link down. The result is the process exit code.
func RunHelper(configurations string) int {
	h := &helper{configurations: configurations, lookup: kernelLinks, upTimeout: defaultUpTimeout}
	return h.serve(os.Stdin, os.Stdout)
}

type helper struct {
	// configurations is the directory of the WireGuard configurations.
	configurations string
	lookup         linkLookup
	upTimeout      time.Duration

	managed []Interface
	own     *Link
}

func (h *helper) serve(in io.Reader, out io.Writer) int {
	encoder := json.NewEncoder(out)
	managed, unused, err := readConfigurations(h.configurations)
	if err != nil {
		refusal := failed(failOther, "", err.Error())
		refusal.Kind = kindClosed
		encoder.Encode(refusal)
		return 1
	}
	h.managed = managed

	ctx, stop := context.WithCancelCause(context.Background())
	defer stop(nil)

	// SIGPIPE is caught so that cleanup survives a closed stdout. It must not be
	// ignored: wg-quick would inherit that.
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGPIPE, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range signals {
			if sig != syscall.SIGPIPE {
				stop(errStopping)
			}
		}
	}()

	requests := make(chan []byte, maxQueued)
	go func() {
		defer stop(errStopping)
		scanner := bufio.NewScanner(in)
		scanner.Buffer(nil, maxRequest)
		for scanner.Scan() {
			select {
			case requests <- bytes.Clone(scanner.Bytes()):
			default: // Not our client: it sends one request at a time.
				return
			}
		}
	}()

	if encoder.Encode(message{Kind: kindReady, Managed: managed, Unused: unused}) != nil {
		stop(errStopping)
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case line := <-requests:
			if ctx.Err() != nil {
				break
			}
			reply := h.handle(ctx, line)
			reply.Kind, reply.Own = kindReply, h.own
			if encoder.Encode(reply) != nil {
				stop(errStopping)
			}
		}
	}

	closed := h.takeDown()
	closed.Kind, closed.Own = kindClosed, h.own
	encoder.Encode(closed)
	if closed.Failure != nil {
		return 1
	}
	return 0
}

func (h *helper) handle(ctx context.Context, line []byte) message {
	var req request
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil || decoder.More() {
		return rejected()
	}
	switch {
	case req.Op == opActivate && slices.Contains(h.managed, req.Interface):
		return h.activate(ctx, req.Interface)
	case req.Op == opPeer && req.Interface == "":
		return h.peer(ctx)
	}
	return rejected()
}

func rejected() message {
	return failed(failRejected, "", "запит відхилено")
}

func failed(kind failureKind, name Interface, text string) message {
	return message{Failure: &failure{Kind: kind, Interface: name, Text: text}}
}

func (h *helper) activate(ctx context.Context, name Interface) message {
	if refusal := h.refuseForeign(); refusal != nil {
		return *refusal
	}
	result := h.takeDown()
	if result.Failure != nil {
		return result
	}
	// Bringing the old link down takes time in which another process may act.
	if refusal := h.refuseForeign(); refusal != nil {
		refusal.Warnings = result.Warnings
		return *refusal
	}
	up := h.bringUp(ctx, name)
	up.Warnings = append(result.Warnings, up.Warnings...)
	return up
}

func (h *helper) refuseForeign() *message {
	links, err := h.lookup()
	if err != nil {
		refusal := failed(failOther, "", err.Error())
		return &refusal
	}
	if foreign := foreignLinks(links, h.managed, h.own); len(foreign) > 0 {
		refusal := failed(failConflict, foreign[0], "")
		return &refusal
	}
	return nil
}

// takeDown removes the own link, if it still exists.
func (h *helper) takeDown() message {
	if h.own == nil {
		return message{}
	}
	name := h.own.Name
	links, err := h.lookup()
	if err != nil {
		return failed(failDown, name, err.Error())
	}
	if !owns(links, h.own) {
		h.own = nil
		return message{}
	}
	run := runWgQuick(context.Background(), "down", name)
	links, err = h.lookup()
	if err != nil {
		return failed(failDown, name, err.Error())
	}
	if owns(links, h.own) {
		if run.err == nil {
			return failed(failDown, name, "інтерфейс залишився після успішного wg-quick down")
		}
		return failed(failDown, name, failureText("down", name, run))
	}
	h.own = nil
	if run.err != nil {
		return message{Warnings: []string{fmt.Sprintf(
			"wg-quick down %s: інтерфейс опущено з помилкою: %s", name, failureText("down", name, run))}}
	}
	return message{}
}

func (h *helper) bringUp(ctx context.Context, name Interface) message {
	if ctx.Err() != nil {
		return failed(failUp, name, errStopping.Error())
	}
	upCtx, cancel := context.WithTimeoutCause(ctx, h.upTimeout, errUpTimeout)
	defer cancel()
	run := runWgQuick(upCtx, "up", name)

	links, err := h.lookup()
	if err != nil {
		// Without the index the link cannot be identified as own, so it is left alone.
		return failed(failUp, name, err.Error())
	}
	index, exists := links[name]
	if run.err == nil {
		if !exists {
			return failed(failUp, name, "інтерфейс не з'явився після успішного wg-quick up")
		}
		h.own = &Link{name, index}
		return message{}
	}

	result := failed(failUp, name, failureText("up", name, run))
	if !exists {
		return result
	}
	created, deleted := tracedLink(name, run.output)
	if !created {
		return failed(failConflict, name, "")
	}
	if deleted || !run.complete {
		// Another process can have raised the link after a rollback.
		return result
	}
	// wg-quick created the link but did not roll back.
	h.own = &Link{name, index}
	down := h.takeDown()
	result.Warnings = down.Warnings
	if down.Failure != nil {
		result.Warnings = append(result.Warnings,
			fmt.Sprintf("wg-quick down %s: %s", name, down.Failure.Text))
	}
	return result
}

func failureText(action string, name Interface, run wgQuickRun) string {
	text := run.err.Error()
	if output := describeFailure(action, name, run.output); output != "" {
		text += ": " + output
	}
	return text
}

// peer reports the endpoint and latest handshake of the most recently active
// peer. Peer public keys are used only to join the two outputs.
func (h *helper) peer(ctx context.Context) message {
	links, err := h.lookup()
	if err != nil {
		return failed(failOther, "", err.Error())
	}
	if !owns(links, h.own) {
		return failed(failOther, "", errNoActiveLink.Error())
	}
	ctx, cancel := context.WithTimeout(ctx, peerTimeout)
	defer cancel()
	endpoints, err := wgShow(ctx, h.own.Name, "endpoints")
	if err != nil {
		return failed(failOther, "", "wg show: "+err.Error())
	}
	handshakes, err := wgShow(ctx, h.own.Name, "latest-handshakes")
	if err != nil {
		return failed(failOther, "", "wg show: "+err.Error())
	}

	result := message{}
	found := false
	for key, value := range handshakes {
		at, err := strconv.ParseInt(value, 10, 64)
		if err != nil || found && at <= result.Handshake {
			continue
		}
		found = true
		result.Handshake, result.Endpoint = at, ""
		if endpoint, err := netip.ParseAddrPort(endpoints[key]); err == nil {
			result.Endpoint = endpoint.String()
		}
	}
	return result
}

// wgShow returns one value per peer public key.
func wgShow(ctx context.Context, name Interface, field string) (map[string]string, error) {
	// The error carries only the exit status; stderr is discarded.
	cmd := exec.CommandContext(ctx, "wg", "show", string(name), field)
	cmd.WaitDelay = outputGrace
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	values := map[string]string{}
	for line := range strings.Lines(stdout.String()) {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "\t"); ok {
			values[key] = value
		}
	}
	return values, nil
}
