package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"time"
)

// HelperArgument is the only command-line argument of the process that must
// call RunHelper.
const HelperArgument = "wireguard-helper"

var (
	// ErrHelperLost means that the helper ended without being asked to. A link it
	// owned may still be up.
	ErrHelperLost = errors.New("привілейований процес WireGuard несподівано завершився")

	errNoActiveLink = errors.New("активний інтерфейс відсутній")
)

// ConflictError reports a link of a managed interface that belongs to another process.
type ConflictError struct{ Interface Interface }

func (e *ConflictError) Error() string {
	return fmt.Sprintf("інтерфейс %s уже піднято іншим процесом", e.Interface)
}

// DownError reports that an own link is still up after "wg-quick down".
type DownError struct {
	Interface Interface
	Reason    string
}

func (e *DownError) Error() string {
	return fmt.Sprintf("wg-quick down %s: %s", e.Interface, e.Reason)
}

// UpError reports a failed "wg-quick up".
type UpError struct {
	Interface Interface
	Reason    string
}

func (e *UpError) Error() string {
	return fmt.Sprintf("wg-quick up %s: %s", e.Interface, e.Reason)
}

// Client controls the privileged helper. Its methods are safe for concurrent use.
type Client struct {
	lookup linkLookup
	stdin  io.WriteCloser

	// turn holds a token while a request awaits its reply.
	turn    chan struct{}
	replies chan message
	// done is closed after the helper process has ended and closed is set.
	done   chan struct{}
	closed *message
	// managed and unused are set before the client is returned.
	managed, unused []Interface

	mu  sync.Mutex
	own *Link
	// activating is set from the request of an activation until the helper
	// reports its own link again.
	activating *activation
}

type activation struct {
	target Interface
	// before holds the links that existed when the activation was requested.
	before map[Interface]int
}

// Start runs the helper through sudo and waits until it is ready. Until then
// sudo prompts on the controlling terminal and its messages go to terminal;
// nothing is written there afterwards. Cancelling ctx abandons the start.
func Start(ctx context.Context, terminal io.Writer) (*Client, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return start(ctx, exec.Command("sudo", "--", executable, HelperArgument), terminal, kernelLinks)
}

func start(ctx context.Context, cmd *exec.Cmd, terminal io.Writer, lookup linkLookup) (*Client, error) {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	startup := &gatedWriter{target: terminal}
	cmd.Stderr = startup
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("не вдалося запустити sudo: %w", err)
	}

	c := &Client{
		lookup:  lookup,
		stdin:   stdin,
		turn:    make(chan struct{}, 1),
		replies: make(chan message, 1),
		done:    make(chan struct{}),
	}
	ready := make(chan struct{})
	var exitErr error
	go func() {
		defer close(c.done)
		c.receive(json.NewDecoder(stdout), func(msg message) {
			c.managed, c.unused = msg.Managed, msg.Unused
			startup.shut()
			close(ready)
		})
		stdin.Close()
		io.Copy(io.Discard, stdout)
		exitErr = cmd.Wait()
	}()

	select {
	case <-ready:
		return c, nil
	case <-c.done:
		if c.closed != nil && c.closed.Failure != nil {
			return nil, c.closed.Failure.asError()
		}
		if exitErr == nil {
			exitErr = ErrHelperLost
		}
		return nil, fmt.Errorf("sudo не запустив привілейований процес: %w", exitErr)
	case <-ctx.Done():
		stdin.Close()
		cmd.Process.Signal(syscall.SIGTERM)
		startup.shut()
		return nil, ctx.Err()
	}
}

// receive reads helper messages until the output ends or is not understood.
func (c *Client) receive(decoder *json.Decoder, ready func(message)) {
	started := false
	for {
		var msg message
		if decoder.Decode(&msg) != nil {
			return
		}
		switch {
		case msg.Kind == kindReady && !started:
			started = true
			ready(msg)
		case msg.Kind == kindReply && len(c.turn) == 1:
			c.setOwn(msg.Own)
			c.replies <- msg
		case msg.Kind == kindClosed:
			c.setOwn(msg.Own)
			c.closed = &msg
			return
		default:
			return
		}
	}
}

// call sends one request. A reply that arrives after ctx has ended is dropped.
func (c *Client) call(ctx context.Context, req request) (message, error) {
	select {
	case c.turn <- struct{}{}:
	case <-c.done:
		return message{}, ErrHelperLost
	case <-ctx.Done():
		return message{}, ctx.Err()
	}
	line, err := json.Marshal(req)
	if err != nil {
		<-c.turn
		return message{}, err
	}
	if req.Op == opActivate {
		before, err := c.lookup()
		if err != nil {
			<-c.turn
			return message{}, err
		}
		c.setActivating(&activation{req.Interface, before})
	}
	if _, err := c.stdin.Write(append(line, '\n')); err != nil {
		c.setActivating(nil)
		<-c.turn
		return message{}, ErrHelperLost
	}

	result := make(chan message, 1)
	go func() {
		select {
		case msg := <-c.replies:
			result <- msg
		case <-c.done:
			close(result)
		}
		<-c.turn
	}()
	select {
	case msg, ok := <-result:
		if !ok {
			return message{}, ErrHelperLost
		}
		return msg, msg.Failure.asError()
	case <-ctx.Done():
		return message{}, ctx.Err()
	}
}

func (f *failure) asError() error {
	if f == nil {
		return nil
	}
	switch f.Kind {
	case failConflict:
		return &ConflictError{f.Interface}
	case failDown:
		return &DownError{f.Interface, f.Text}
	case failUp:
		return &UpError{f.Interface, f.Text}
	}
	return errors.New(f.Text)
}

// Managed returns the interfaces the program manages, at least one, in their
// order of use.
func (c *Client) Managed() []Interface { return slices.Clone(c.managed) }

// Unused returns the configured interfaces beyond the limit of managed ones.
func (c *Client) Unused() []Interface { return slices.Clone(c.unused) }

// Activate replaces the own link, if any, with a new link of the given
// managed interface. It blocks for as long as wg-quick runs; only Close interrupts it.
// The warnings are valid with and without an error.
//
// Errors: *ConflictError when a link of another process exists, *DownError when
// the old link could not be removed and stays active, *UpError when the new
// link could not be created, ErrHelperLost.
func (c *Client) Activate(name Interface) (warnings []string, err error) {
	reply, err := c.call(context.Background(), request{Op: opActivate, Interface: name})
	return reply.Warnings, err
}

// Peer describes the remote side of the active link.
type Peer struct {
	// Endpoint is empty when the kernel knows none.
	Endpoint string
	// LatestHandshake is zero when there was none.
	LatestHandshake time.Time
}

// Peer waits for a running Activate, or until ctx ends.
func (c *Client) Peer(ctx context.Context) (Peer, error) {
	reply, err := c.call(ctx, request{Op: opPeer})
	if err != nil {
		return Peer{}, err
	}
	peer := Peer{Endpoint: reply.Endpoint}
	if reply.Handshake > 0 {
		peer.LatestHandshake = time.Unix(reply.Handshake, 0)
	}
	return peer, nil
}

// Active returns the own link if it still exists.
func (c *Client) Active() (Link, bool) {
	link, err := c.active()
	return link, err == nil
}

func (c *Client) active() (Link, error) {
	c.mu.Lock()
	own := c.own
	c.mu.Unlock()
	if own == nil {
		return Link{}, errNoActiveLink
	}
	links, err := c.lookup()
	if err != nil {
		return Link{}, err
	}
	if !owns(links, own) {
		return Link{}, errNoActiveLink
	}
	return *own, nil
}

// PossiblyLeftUp returns the interface that an activation can have left up
// because the helper was lost before it reported the result. Another process
// can have raised it as well. The result is meaningful after Close.
func (c *Client) PossiblyLeftUp() (Interface, bool) {
	c.mu.Lock()
	lost := c.activating
	c.mu.Unlock()
	if lost == nil {
		return "", false
	}
	links, err := c.lookup()
	if err != nil {
		return "", false
	}
	index, exists := links[lost.target]
	if !exists || index == lost.before[lost.target] {
		return "", false
	}
	return lost.target, true
}

// setOwn takes over what the helper reports.
func (c *Client) setOwn(own *Link) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.own, c.activating = own, nil
}

func (c *Client) setActivating(a *activation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activating = a
}

// Conflicts returns the managed interfaces raised by other processes. The
// result is meaningless while Activate runs.
func (c *Client) Conflicts() ([]Interface, error) {
	c.mu.Lock()
	own := c.own
	c.mu.Unlock()
	links, err := c.lookup()
	if err != nil {
		return nil, err
	}
	return foreignLinks(links, c.managed, own), nil
}

// Done is closed when the helper process has ended.
func (c *Client) Done() <-chan struct{} { return c.done }

// Close interrupts a running Activate, makes the helper bring the own link
// down and waits for it to end. It returns *DownError if the link is still up
// and ErrHelperLost if the helper ended without reporting the result.
func (c *Client) Close() error {
	c.stdin.Close()
	<-c.done
	if c.closed == nil {
		return ErrHelperLost
	}
	return c.closed.Failure.asError()
}

// gatedWriter forwards to target until shut.
type gatedWriter struct {
	mu     sync.Mutex
	target io.Writer
}

func (w *gatedWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.target != nil {
		w.target.Write(data)
	}
	return len(data), nil
}

func (w *gatedWriter) shut() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.target = nil
}
