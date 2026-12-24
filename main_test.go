package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"vpn-panel/internal/session"
	"vpn-panel/internal/wireguard"
)

// programVariable makes the test binary run as the real program, which also
// starts itself as the helper. Its value replaces the directory of the
// WireGuard configurations.
const programVariable = "VPN_PANEL_TEST_PROGRAM"

func TestMain(m *testing.M) {
	if directory := os.Getenv(programVariable); directory != "" {
		configurations = directory
		os.Exit(run())
	}
	os.Exit(m.Run())
}

const (
	openScreen  = "\x1b[?1049h"
	closeScreen = "\x1b[?1049l"
)

// program is the running program in a terminal, with substitute commands.
type program struct {
	*testing.T
	dir      string
	cmd      *exec.Cmd
	terminal *os.File

	mu     sync.Mutex
	output bytes.Buffer
}

// newProgram prepares the program with the given substitute for sudo and an
// empty directory of configurations. No substitute creates a link, so every
// activation fails.
func newProgram(t *testing.T, sudo string) *program {
	t.Helper()
	p := &program{T: t, dir: t.TempDir()}
	for name, script := range map[string]string{
		"sudo":       sudo,
		"wg-quick":   `echo "$@" >> "$DIR/wg-quick.calls"; exit 1`,
		"wg":         "exit 1",
		"ssh":        `echo "$@" >> "$DIR/ssh.calls"; exit 255`,
		"resolvectl": "exit 1",
	} {
		script = "#!/bin/sh\nDIR=" + p.dir + "\n" + script + "\n"
		if err := os.WriteFile(filepath.Join(p.dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(p.dir, "configurations"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// startProgram runs the program with two configurations. No real link has
// their names, so the links of the host do not matter.
func startProgram(t *testing.T, sudo string) *program {
	t.Helper()
	p := newProgram(t, sudo)
	for _, name := range []string{"vpn-panel-a", "vpn-panel-b"} {
		if err := os.WriteFile(filepath.Join(p.dir, "configurations", name+".conf"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p.start()
	return p
}

func (p *program) start() {
	p.Helper()
	terminal, device := openTerminal(p.T)
	p.terminal = terminal
	p.cmd = exec.Command(os.Args[0])
	p.cmd.Env = append(os.Environ(), programVariable+"="+filepath.Join(p.dir, "configurations"), "TERM=xterm-256color",
		"PATH="+p.dir+":"+os.Getenv("PATH"))
	p.cmd.Stdin, p.cmd.Stdout, p.cmd.Stderr = device, device, device
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := p.cmd.Start(); err != nil {
		p.Fatal(err)
	}
	device.Close()
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, err := terminal.Read(buffer)
			p.mu.Lock()
			p.output.Write(buffer[:n])
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
}

func openTerminal(t *testing.T) (terminal, device *os.File) {
	t.Helper()
	terminal, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { terminal.Close() })
	unlock, number := int32(0), int32(0)
	size := [4]uint16{24, 80}
	for request, argument := range map[uintptr]unsafe.Pointer{
		syscall.TIOCSPTLCK: unsafe.Pointer(&unlock),
		syscall.TIOCGPTN:   unsafe.Pointer(&number),
		syscall.TIOCSWINSZ: unsafe.Pointer(&size),
	} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), request, uintptr(argument)); errno != 0 {
			t.Fatal(errno)
		}
	}
	device, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return terminal, device
}

func (p *program) text() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.output.String()
}

func (p *program) read(name string) string {
	data, err := os.ReadFile(filepath.Join(p.dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		p.Fatal(err)
	}
	return string(data)
}

func (p *program) waitUntil(what string, reached func() bool) {
	p.Helper()
	for deadline := time.Now().Add(10 * time.Second); !reached(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			p.cmd.Process.Kill()
			p.Fatalf("timed out: %s\n%q", what, p.text())
		}
	}
}

func (p *program) requireExit(code int) {
	p.Helper()
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		p.cmd.Wait()
	}()
	p.waitUntil("exit", func() bool {
		select {
		case <-exited:
			return true
		default:
			return false
		}
	})
	if got := p.cmd.ProcessState.ExitCode(); got != code {
		p.Errorf("exit code %d, want %d\n%q", got, code, p.text())
	}
}

const workingSudo = `[ "$1" = -- ] && shift; echo $$ > "$DIR/helper.pid"; exec "$@"`

func TestExit(t *testing.T) {
	signal := func(sig syscall.Signal) func(*program) {
		return func(p *program) { p.cmd.Process.Signal(sig) }
	}
	for name, test := range map[string]struct {
		cause func(*program)
		code  int
		// message is printed after the screen has closed.
		message string
	}{
		"Q":       {func(p *program) { p.terminal.WriteString("q") }, 0, ""},
		"Ctrl+C":  {func(p *program) { p.terminal.WriteString("\x03") }, 130, ""},
		"SIGINT":  {signal(syscall.SIGINT), 130, ""},
		"SIGTERM": {signal(syscall.SIGTERM), 143, ""},
		"SIGHUP":  {signal(syscall.SIGHUP), 129, ""},
		"SIGTERM to the process group": {func(p *program) {
			syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
		}, 143, ""},
		"terminal closed": {func(p *program) { p.terminal.Close() }, 129, ""},
		"helper killed": {func(p *program) {
			pid, err := strconv.Atoi(strings.TrimSpace(p.read("helper.pid")))
			if err != nil {
				p.Fatal(err)
			}
			syscall.Kill(pid, syscall.SIGKILL)
		}, 1, wireguard.ErrHelperLost.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := startProgram(t, workingSudo)
			p.waitUntil("screen", func() bool { return strings.Contains(p.text(), openScreen) })
			p.waitUntil("both interfaces tried", func() bool {
				return strings.HasPrefix(p.read("wg-quick.calls"), "up vpn-panel-a\nup vpn-panel-b\n")
			})
			test.cause(p)
			p.requireExit(test.code)
			if calls := p.read("ssh.calls"); calls != "" {
				t.Errorf("ssh ran without a working VPN: %q", calls)
			}
			if name == "terminal closed" {
				return
			}
			p.waitUntil("closed screen", func() bool { return strings.Contains(p.text(), closeScreen) })
			_, after, _ := strings.Cut(p.text(), closeScreen)
			if printed := strings.Contains(after, "vpn-panel:"); printed != (test.message != "") ||
				!strings.Contains(after, test.message) {
				t.Errorf("after the screen: %q, want %q", after, test.message)
			}
		})
	}
}

func TestWithoutConfigurations(t *testing.T) {
	for name, test := range map[string]struct {
		prepare func(directory string) error
		message string
	}{
		"empty list": {func(directory string) error {
			return os.WriteFile(filepath.Join(directory, "all.conf"), nil, 0o600)
		}, "немає жодної придатної конфігурації"},
		"unreadable directory": {os.Remove, "no such file or directory"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProgram(t, workingSudo)
			directory := filepath.Join(p.dir, "configurations")
			if err := test.prepare(directory); err != nil {
				t.Fatal(err)
			}
			p.start()
			p.requireExit(1)
			p.waitUntil("message", func() bool { return strings.Contains(p.text(), test.message) })
			if text := p.text(); !strings.Contains(text, directory) || strings.Contains(text, "sudo") ||
				strings.Contains(text, openScreen) {
				t.Errorf("output %q", text)
			}
			pid, err := strconv.Atoi(strings.TrimSpace(p.read("helper.pid")))
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
				t.Errorf("the helper still runs: %v", err)
			}
		})
	}
}

func TestSudoRefused(t *testing.T) {
	for name, test := range map[string]struct {
		sudo  string
		cause func(*program)
		code  int
	}{
		"refused": {"echo refusal >&2; exit 1", func(*program) {}, 1},
		"interrupted at the password prompt": {`echo refusal >&2; exec sleep 60`,
			func(p *program) { p.terminal.WriteString("\x03") }, 130},
	} {
		t.Run(name, func(t *testing.T) {
			p := startProgram(t, test.sudo)
			p.waitUntil("sudo", func() bool { return strings.Contains(p.text(), "refusal") })
			test.cause(p)
			p.requireExit(test.code)
			if calls := p.read("wg-quick.calls"); calls != "" || strings.Contains(p.text(), openScreen) {
				t.Errorf("wg-quick calls %q, output %q", calls, p.text())
			}
		})
	}
}

func TestReportResult(t *testing.T) {
	down := &wireguard.DownError{Interface: "wg1", Reason: "зайнято"}
	for name, test := range map[string]struct {
		result    session.Result
		signalled bool
		want      []string
	}{
		"clean":                    {session.Result{}, false, nil},
		"helper ended by a signal": {session.Result{Err: wireguard.ErrHelperLost}, true, nil},
		"interface still up": {session.Result{Err: down, LeftUp: "wg1"}, true,
			[]string{"зайнято", "sudo wg-quick down wg1"}},
		"helper lost with the interface up": {session.Result{Err: wireguard.ErrHelperLost, LeftUp: "wg0"}, true,
			[]string{wireguard.ErrHelperLost.Error(), "wg0 залишився", "sudo wg-quick down wg0"}},
		"helper lost during an activation": {session.Result{Err: wireguard.ErrHelperLost, PossiblyLeftUp: "wg0"}, true,
			[]string{wireguard.ErrHelperLost.Error(), "wg0 міг залишитися", "sudo wg-quick down wg0"}},
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			reportResult(&out, test.result, test.signalled)
			if test.want == nil && out.Len() > 0 {
				t.Errorf("unexpected report %q", out.String())
			}
			for _, part := range test.want {
				if !strings.Contains(out.String(), part) {
					t.Errorf("report %q lacks %q", out.String(), part)
				}
			}
		})
	}
}
