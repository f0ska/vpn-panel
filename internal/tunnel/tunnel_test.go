package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary doubles as the substitute ssh and as the real askpass mode.
const behaviourVariable = "TUNNEL_TEST_SSH"

func TestMain(m *testing.M) {
	if behaviour, ok := os.LookupEnv(behaviourVariable); ok {
		os.Unsetenv(behaviourVariable)
		fakeSSH(strings.Fields(behaviour))
	}
	if AskpassRequested() {
		os.Exit(RunAskpass())
	}
	os.Exit(m.Run())
}

// fakeSSH performs the steps in order, then waits for a signal.
func fakeSSH(steps []string) {
	port := os.Args[slices.Index(os.Args, "-D")+1]
	for _, step := range steps {
		name, value, _ := strings.Cut(step, "=")
		switch name {
		case "args":
			fmt.Println("args", strings.Join(os.Args[1:], "|"))
		case "prompt":
			askpass := exec.Command(os.Getenv("SSH_ASKPASS"), value)
			answer, err := askpass.Output()
			fmt.Printf("answer %q %v\n", answer, err)
		case "abandon-prompt":
			askpass := exec.Command(os.Getenv("SSH_ASKPASS"), value)
			askpass.Start()
			fmt.Println("askpass", askpass.Process.Pid)
		case "debug":
			for i := range 7 {
				fmt.Fprintf(os.Stderr, "debug%d: line %d\r\n", i%3+1, i)
			}
		case "listen4", "listen6":
			network, address := "tcp4", "0.0.0.0:"
			if name == "listen6" {
				network, address = "tcp6", "[::]:"
			}
			listener, err := net.Listen(network, address+port)
			if err != nil {
				fmt.Println(err)
				os.Exit(255)
			}
			go serveSOCKS(listener, value)
			fmt.Println("listening")
		case "wait":
			for {
				if _, err := os.Stat(value); err == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		case "exit":
			os.Exit(255)
		}
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM)
	<-signals
	os.Exit(255)
}

// serveSOCKS reacts to every CONNECT request for the expected target as told.
func serveSOCKS(listener net.Listener, reaction string) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		io.ReadFull(conn, make([]byte, 3))
		conn.Write([]byte{5, 0})
		request := make([]byte, 10)
		io.ReadFull(conn, request)
		if string(request) != "\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x16" {
			conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
			continue
		}
		switch reaction {
		case "reply":
			conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		case "close":
			conn.Close()
		case "die":
			os.Exit(255)
		}
	}
}

// newTunnel returns a tunnel on a free port whose ssh performs the given steps.
func newTunnel(t *testing.T, steps string) *Tunnel {
	t.Helper()
	bin := t.TempDir()
	script := fmt.Sprintf("#!/bin/sh\n%s='%s' exec '%s' \"$@\"\n", behaviourVariable, steps, os.Args[0])
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return &Tunnel{port: listener.Addr().(*net.TCPAddr).Port}
}

func startTunnel(t *testing.T, tunnel *Tunnel) *Process {
	t.Helper()
	p, err := tunnel.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
	return p
}

// waitEvent skips events until one of type E and returns it.
func waitEvent[E Event](t *testing.T, p *Process) E {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case event, open := <-p.Events():
			if !open {
				t.Fatal("events ended")
			}
			if wanted, ok := event.(E); ok {
				return wanted
			}
		case <-timeout:
			t.Fatal("no event")
		}
	}
}

func listenAs(t *testing.T, network string, tunnel *Tunnel) net.Listener {
	t.Helper()
	listener, err := net.Listen(network, fmt.Sprintf(":%d", tunnel.port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func TestOutput(t *testing.T) {
	tunnel := newTunnel(t, "args debug exit")
	p := startTunnel(t, tunnel)
	var events []Event
	for event := range p.Events() {
		events = append(events, event)
	}
	args := fmt.Sprintf("args -vvv|-o|ServerAliveInterval 60|-g|-N|-D|%d|-o|ExitOnForwardFailure=yes|bastion", tunnel.port)
	if len(events) != 2 || events[0] != LogLine(args) {
		t.Fatalf("events = %q", events)
	}
	if exited, ok := events[1].(Exited); !ok || exited.Err == nil {
		t.Errorf("last event = %#v", events[1])
	}
	want := []string{"debug3: line 2", "debug1: line 3", "debug2: line 4", "debug3: line 5", "debug1: line 6"}
	if tail := p.DebugTail(); !slices.Equal(tail, want) {
		t.Errorf("DebugTail() = %q, want %q", tail, want)
	}
}

func TestPromptAnswered(t *testing.T) {
	p := startTunnel(t, newTunnel(t, "prompt=Password:"))
	opened := waitEvent[PromptOpened](t, p)
	if opened.Prompt.Text != "Password:" || opened.Prompt.Notice {
		t.Errorf("prompt = %+v", opened.Prompt)
	}
	opened.Prompt.Answer("s3 cret")
	if closed := waitEvent[PromptClosed](t, p); closed.Prompt != opened.Prompt {
		t.Error("another prompt was closed")
	}
	if line := waitEvent[LogLine](t, p); line != `answer "s3 cret\n" <nil>` {
		t.Errorf("ssh received %s", line)
	}
}

func TestPromptCancelled(t *testing.T) {
	p := startTunnel(t, newTunnel(t, "prompt=Password:"))
	opened := waitEvent[PromptOpened](t, p)
	p.Stop()
	if closed := waitEvent[PromptClosed](t, p); closed.Prompt != opened.Prompt {
		t.Error("another prompt was closed")
	}
	waitEvent[Exited](t, p)
}

func TestPromptEndsWithSSH(t *testing.T) {
	gate := filepath.Join(t.TempDir(), "gate")
	p := startTunnel(t, newTunnel(t, "abandon-prompt=Password: wait="+gate+" exit"))
	var askpass int
	var opened *Prompt
	for askpass == 0 || opened == nil {
		switch event := (<-p.Events()).(type) {
		case LogLine:
			fmt.Sscanf(string(event), "askpass %d", &askpass)
		case PromptOpened:
			opened = event.Prompt
		default:
			t.Fatalf("unexpected event %#v", event)
		}
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if closed := waitEvent[PromptClosed](t, p); closed.Prompt != opened {
		t.Error("another prompt was closed")
	}
	waitEvent[Exited](t, p)
	for range 500 {
		if status, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", askpass)); err != nil || strings.Contains(string(status), ") Z ") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the askpass process outlived ssh")
}

func TestCheck(t *testing.T) {
	for name, tc := range map[string]struct {
		reaction string
		passes   bool
	}{
		"success reply, then silence":        {"reply", true},
		"closed without a reply":             {"close", true},
		"closed without a reply by ssh exit": {"die", false},
		"silence":                            {"silent", false},
	} {
		t.Run(name, func(t *testing.T) {
			tunnel := newTunnel(t, "listen4="+tc.reaction)
			p := startTunnel(t, tunnel)
			waitEvent[LogLine](t, p)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := tunnel.Check(ctx, p); (err == nil) != tc.passes {
				t.Errorf("Check() = %v", err)
			}
		})
	}
}

func TestPortListeners(t *testing.T) {
	requireConflict := func(t *testing.T, tunnel *Tunnel, p *Process) {
		t.Helper()
		if conflict, err := tunnel.Conflict(p); err != nil || !conflict {
			t.Errorf("Conflict() = %v, %v, want true", conflict, err)
		}
		if err := tunnel.Check(context.Background(), p); !errors.Is(err, ErrPortConflict) {
			t.Errorf("Check() = %v, want ErrPortConflict", err)
		}
	}
	t.Run("another process before start", func(t *testing.T) {
		tunnel := newTunnel(t, "")
		listener := listenAs(t, "tcp4", tunnel)
		if _, err := tunnel.Start(); !errors.Is(err, ErrPortConflict) {
			t.Errorf("Start() = %v, want ErrPortConflict", err)
		}
		listener.Close()
		if conflict, err := tunnel.Conflict(nil); err != nil || conflict {
			t.Errorf("Conflict() after release = %v, %v", conflict, err)
		}
	})
	t.Run("another process during a prompt", func(t *testing.T) {
		tunnel := newTunnel(t, "prompt=Password: listen4=reply")
		p := startTunnel(t, tunnel)
		waitEvent[PromptOpened](t, p)
		if err := tunnel.Check(context.Background(), p); err == nil || errors.Is(err, ErrPortConflict) {
			t.Errorf("Check() without a listener = %v", err)
		}
		listenAs(t, "tcp4", tunnel)
		requireConflict(t, tunnel, p)
	})
	t.Run("another process on IPv4 and ssh on IPv6", func(t *testing.T) {
		tunnel := newTunnel(t, "prompt=Password: listen6=reply")
		p := startTunnel(t, tunnel)
		opened := waitEvent[PromptOpened](t, p)
		listenAs(t, "tcp4", tunnel)
		opened.Prompt.Answer("")
		waitEvent[LogLine](t, p)
		if line := waitEvent[LogLine](t, p); line != "listening" {
			t.Fatalf("ssh: %s", line)
		}
		requireConflict(t, tunnel, p)
	})
	t.Run("ssh alone on both", func(t *testing.T) {
		tunnel := newTunnel(t, "listen4=reply listen6=reply")
		p := startTunnel(t, tunnel)
		waitEvent[LogLine](t, p)
		waitEvent[LogLine](t, p)
		if conflict, err := tunnel.Conflict(p); err != nil || conflict {
			t.Errorf("Conflict() = %v, %v", conflict, err)
		}
		if err := tunnel.Check(context.Background(), p); err != nil {
			t.Errorf("Check() = %v", err)
		}
	})
}
