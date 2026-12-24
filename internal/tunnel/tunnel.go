// Package tunnel runs the SSH process that provides the SOCKS proxy, relays its
// prompts and checks the proxy.
//
// Error texts are user-facing and therefore Ukrainian.
package tunnel

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Port is the TCP port of the SOCKS proxy. It listens on all addresses.
const Port = 8888

const (
	debugTailLines = 5
	maxLine        = 4 << 10
	maxQueuedLines = 1000
	// stopGrace is how long ssh may take to end after SIGTERM.
	stopGrace = 3 * time.Second
	// outputGrace bounds the wait for output after ssh has exited, because a
	// process started by ssh can keep the pipe open.
	outputGrace = 500 * time.Millisecond
)

// ErrPortConflict means that another process listens on the SOCKS port.
var ErrPortConflict = errors.New("порт SOCKS зайнятий іншим процесом")

// Tunnel starts ssh processes and observes the SOCKS port.
type Tunnel struct{ port int }

func New() *Tunnel { return &Tunnel{port: Port} }

// Conflict reports whether a process other than p listens on the SOCKS port.
// Without a started process p is nil.
func (t *Tunnel) Conflict(p *Process) (bool, error) {
	listeners, err := t.listeners(p)
	return listeners.foreign, err
}

func (t *Tunnel) listeners(p *Process) (portListeners, error) {
	listeners, err := findListeners(t.port, p.pid())
	if err != nil {
		return listeners, fmt.Errorf("не вдалося перевірити порт %d: %w", t.port, err)
	}
	return listeners, nil
}

// Event is one of LogLine, PromptOpened, PromptClosed and Exited.
type Event interface{ event() }

type (
	// LogLine is an ssh output line that is not a debug message.
	LogLine string
	// PromptOpened and PromptClosed carry the same Prompt. A prompt closes when
	// it is answered or when its askpass process or ssh ends.
	PromptOpened struct{ Prompt *Prompt }
	PromptClosed struct{ Prompt *Prompt }
	// Exited is the last event. Err is nil when ssh exited with status 0.
	Exited struct{ Err error }
)

func (LogLine) event()      {}
func (PromptOpened) event() {}
func (PromptClosed) event() {}
func (Exited) event()       {}

// Process is one started ssh.
type Process struct {
	cmd      *exec.Cmd
	stopping sync.Once
	// reaped is closed when ssh has ended, done after its events are queued.
	reaped, done chan struct{}
	queue        chan Event
	events       chan Event

	mu    sync.Mutex
	debug []string
}

// Start starts ssh. It returns ErrPortConflict without starting when another
// process listens on the SOCKS port. The caller must read Events until closed.
func (t *Tunnel) Start() (*Process, error) {
	conflict, err := t.Conflict(nil)
	if err != nil {
		return nil, err
	}
	if conflict {
		return nil, ErrPortConflict
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	listener, dir, err := listenAskpass()
	if err != nil {
		return nil, fmt.Errorf("не вдалося підготувати запити ssh: %w", err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		listener.Close()
		os.RemoveAll(dir)
		return nil, err
	}

	cmd := exec.Command("ssh", "-vvv", "-o", "ServerAliveInterval 60", "-g", "-N",
		"-D", strconv.Itoa(t.port), "-o", "ExitOnForwardFailure=yes", "bastion")
	cmd.Env = append(os.Environ(),
		"SSH_ASKPASS="+executable,
		"SSH_ASKPASS_REQUIRE=force",
		socketVariable+"="+listener.Addr().String())
	cmd.Stdout, cmd.Stderr = writer, writer
	cmd.SysProcAttr = &syscall.SysProcAttr{
		// Without a controlling terminal ssh and its children cannot use the screen.
		Setsid: true,
		// ssh must not outlive a killed application and keep the port.
		Pdeathsig: syscall.SIGTERM,
	}
	p := &Process{
		cmd:    cmd,
		reaped: make(chan struct{}),
		done:   make(chan struct{}),
		queue:  make(chan Event),
		events: make(chan Event),
	}
	started := make(chan error)
	exited := make(chan error, 1)
	go func() {
		// Pdeathsig fires when the starting thread ends, so the thread is kept.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		writer.Close()
		started <- err
		if err == nil {
			exited <- cmd.Wait()
			close(p.reaped)
		}
	}()
	if err := <-started; err != nil {
		reader.Close()
		listener.Close()
		os.RemoveAll(dir)
		return nil, fmt.Errorf("не вдалося запустити ssh: %w", err)
	}

	go p.forwardEvents()
	go p.supervise(reader, listener, dir, exited)
	return p, nil
}

// listenAskpass opens a socket in a new directory that only the user can enter.
func listenAskpass() (net.Listener, string, error) {
	const pattern = "vpn-panel-"
	dir, err := os.MkdirTemp(os.Getenv("XDG_RUNTIME_DIR"), pattern)
	if err != nil {
		dir, err = os.MkdirTemp("", pattern)
	}
	if err != nil {
		return nil, "", err
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "askpass"))
	if err != nil {
		os.RemoveAll(dir)
		return nil, "", err
	}
	return listener, dir, nil
}

// supervise relays output and prompts until ssh ends, then releases everything
// that belongs to the process.
func (p *Process) supervise(reader *os.File, listener net.Listener, dir string, exited <-chan error) {
	outputRead := make(chan struct{})
	go func() {
		defer close(outputRead)
		p.readOutput(reader)
	}()
	promptsClosed := make(chan struct{})
	go func() {
		defer close(promptsClosed)
		p.servePrompts(listener)
	}()

	<-p.reaped
	listener.Close()
	<-promptsClosed
	os.RemoveAll(dir)
	reader.SetReadDeadline(time.Now().Add(outputGrace))
	<-outputRead
	reader.Close()

	p.queue <- Exited{<-exited}
	close(p.queue)
	close(p.done)
}

func (p *Process) readOutput(reader *os.File) {
	lines := bufio.NewReaderSize(reader, maxLine)
	continued := false
	for {
		data, partial, err := lines.ReadLine()
		if err != nil {
			return
		}
		// The rest of an overlong line is dropped.
		if !continued {
			p.handleLine(strings.TrimSuffix(string(data), "\r"))
		}
		continued = partial
	}
}

func (p *Process) handleLine(line string) {
	for _, prefix := range []string{"debug1:", "debug2:", "debug3:"} {
		if strings.HasPrefix(line, prefix) {
			p.mu.Lock()
			defer p.mu.Unlock()
			if len(p.debug) == debugTailLines {
				p.debug = slices.Delete(p.debug, 0, 1)
			}
			p.debug = append(p.debug, line)
			return
		}
	}
	if strings.TrimSpace(line) != "" {
		p.queue <- LogLine(line)
	}
}

// servePrompts accepts askpass processes until ssh has ended and the listener
// is closed.
func (p *Process) servePrompts(listener net.Listener) {
	var prompts sync.WaitGroup
	defer prompts.Wait()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		prompts.Go(func() {
			finished := make(chan struct{})
			defer close(finished)
			go func() {
				select {
				case <-p.reaped:
					conn.Close()
				case <-finished:
				}
			}()
			serveAskpass(conn, func(e Event) { p.queue <- e })
		})
	}
}

// forwardEvents keeps ssh and Stop independent of how fast Events is read. Log
// lines beyond maxQueuedLines are dropped; other events never are.
func (p *Process) forwardEvents() {
	defer close(p.events)
	incoming := p.queue
	var pending []Event
	for incoming != nil || len(pending) > 0 {
		var out chan Event
		var next Event
		if len(pending) > 0 {
			out, next = p.events, pending[0]
		}
		select {
		case event, open := <-incoming:
			if !open {
				incoming = nil
			} else if _, isLine := event.(LogLine); !isLine || len(pending) < maxQueuedLines {
				pending = append(pending, event)
			}
		case out <- next:
			pending = pending[1:]
		}
	}
}

// Events delivers what happens to the process, in order. It is closed after Exited.
func (p *Process) Events() <-chan Event { return p.events }

// DebugTail returns the last few debug lines of ssh, oldest first.
func (p *Process) DebugTail() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.debug)
}

// Stop ends ssh, which also closes an open prompt, and waits for the end.
func (p *Process) Stop() {
	p.stopping.Do(func() {
		p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.reaped:
		case <-time.After(stopGrace):
			p.cmd.Process.Kill()
		}
	})
	<-p.done
}

func (p *Process) running() bool {
	if p == nil {
		return false
	}
	select {
	case <-p.reaped:
		return false
	default:
		return true
	}
}

// pid is 0 when no process is running.
func (p *Process) pid() int {
	if !p.running() {
		return 0
	}
	return p.cmd.Process.Pid
}
