package wireguard

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary doubles as the real helper process. Links are files in a
// directory, because creating WireGuard links needs privileges.
const (
	linksVariable          = "WIREGUARD_TEST_LINKS"
	configurationsVariable = "WIREGUARD_TEST_CONFIGURATIONS"
	upTimeoutVariable      = "WIREGUARD_TEST_UP_TIMEOUT"
)

// WG0 and WG1 are configured on every test host.
const (
	WG0 Interface = "wg0"
	WG1 Interface = "wg1"
)

func TestMain(m *testing.M) {
	if dir := os.Getenv(linksVariable); dir != "" {
		upTimeout := defaultUpTimeout
		if value, err := time.ParseDuration(os.Getenv(upTimeoutVariable)); err == nil {
			upTimeout = value
		}
		h := &helper{configurations: os.Getenv(configurationsVariable), lookup: directoryLinks(dir), upTimeout: upTimeout}
		os.Exit(h.serve(os.Stdin, os.Stdout))
	}
	os.Exit(m.Run())
}

func directoryLinks(dir string) linkLookup {
	return func() (map[Interface]int, error) {
		links := map[Interface]int{}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			name := Interface(entry.Name())
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if links[name], err = strconv.Atoi(strings.TrimSpace(string(data))); err != nil {
				return nil, err
			}
		}
		return links, nil
	}
}

// fakeWgQuick imitates the messages and link handling of the real script. A test
// replaces the behaviour of one action with on().
const fakeWgQuick = `#!/bin/bash
state=STATE
echo "$1 $2" >> "$state/calls"
create() {
	index=$(($(cat "$state/index") + 1))
	echo $index > "$state/index"
	echo "[#] ip link add dev $1 type wireguard" >&2
	echo $index > "$state/new"
	mv "$state/new" "$state/links/$1"
}
remove() { echo "[#] ip link delete dev $1" >&2; rm "$state/links/$1"; }
if [[ -e "$state/$1-$2" ]]; then
	. "$state/$1-$2"
elif [[ $1 == up ]]; then
	create "$2"
else
	remove "$2"
fi
`

type host struct {
	t     *testing.T
	state string
}

func newHost(t *testing.T) *host {
	t.Helper()
	h := &host{t: t, state: t.TempDir()}
	for _, dir := range []string{"links", "bin", "configurations"} {
		if err := os.Mkdir(filepath.Join(h.state, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.write("index", "100")
	h.configure(WG0, WG1)
	h.command("wg-quick", strings.ReplaceAll(fakeWgQuick, "STATE", h.state))
	t.Setenv("PATH", filepath.Join(h.state, "bin")+":"+os.Getenv("PATH"))
	return h
}

func (h *host) write(name, content string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.state, name), []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// configure adds configurations.
func (h *host) configure(names ...Interface) {
	h.t.Helper()
	for _, name := range names {
		h.write("configurations/"+string(name)+".conf", "")
	}
}

func (h *host) read(name string) string {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.state, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		h.t.Fatal(err)
	}
	return string(data)
}

func (h *host) command(name, script string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.state, "bin", name), []byte(script), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

// on replaces what "wg-quick action name" does.
func (h *host) on(action string, name Interface, script string) {
	h.write(action+"-"+string(name), script)
}

func (h *host) addForeignLink(name Interface, index string) {
	h.write("links/"+string(name), index)
}

func (h *host) requireCalls(calls ...string) {
	h.t.Helper()
	if got := strings.Fields(strings.ReplaceAll(h.read("calls"), " ", ":")); !slices.Equal(got, calls) {
		h.t.Errorf("wg-quick calls = %q, want %q", got, calls)
	}
}

func (h *host) requireLinks(want map[Interface]int) {
	h.t.Helper()
	links, err := directoryLinks(filepath.Join(h.state, "links"))()
	if err != nil {
		h.t.Fatal(err)
	}
	if !maps.Equal(links, want) {
		h.t.Errorf("links = %v, want %v", links, want)
	}
}

func (h *host) waitFor(name string) {
	h.t.Helper()
	for range 500 {
		if h.read(name) != "" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatalf("%s was not written", name)
}

func (h *host) helperCommand() *exec.Cmd {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), linksVariable+"="+filepath.Join(h.state, "links"),
		configurationsVariable+"="+filepath.Join(h.state, "configurations"))
	return cmd
}

func (h *host) start() *Client {
	h.t.Helper()
	return h.startCommand(h.helperCommand())
}

func (h *host) startCommand(cmd *exec.Cmd) *Client {
	h.t.Helper()
	c, err := start(context.Background(), cmd, h.t.Output(), directoryLinks(filepath.Join(h.state, "links")))
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { c.Close() })
	return c
}

func (h *host) activate(c *Client, name Interface) {
	h.t.Helper()
	if warnings, err := c.Activate(name); err != nil || len(warnings) != 0 {
		h.t.Fatalf("Activate(%s) = %q, %v", name, warnings, err)
	}
}

func requireConflict(t *testing.T, err error, name Interface) {
	t.Helper()
	var conflict *ConflictError
	if !errors.As(err, &conflict) || conflict.Interface != name {
		t.Errorf("error = %v, want conflict on %s", err, name)
	}
}

func TestConfigurationsDetermineInterfaces(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare         func(t *testing.T, directory string)
		managed, unused []Interface
	}{
		"names": {func(t *testing.T, directory string) {
			for _, file := range []string{
				"a_=+.-Z89012345.conf", "wg0.conf", "0xvpn.conf", // Accepted; the first has 15 characters.
				"a_=+.-Z890123456.conf", "with space.conf", "ключ.conf", "wg$.conf", ".conf",
				"..conf", "...conf", "all.conf", "default.conf", "interfaces.conf", "0.conf", "42.conf",
				"+5.conf", "0x1F.conf", "0o17.conf", "0b11.conf",
				"-.conf", "-wg.conf", "wg1", "wg1.conf.bak", "wg1.CONF",
			} {
				if err := os.WriteFile(filepath.Join(directory, file), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}, []Interface{"0xvpn", "a_=+.-Z89012345", "wg0"}, nil},
		"types": {func(t *testing.T, directory string) {
			path := func(name string) string { return filepath.Join(directory, name) }
			// Without permissions, so opening a configuration would fail.
			if err := errors.Join(os.WriteFile(path("regular.conf"), nil, 0),
				os.Symlink("regular.conf", path("link.conf")),
				os.Symlink("missing", path("dangling.conf")),
				os.Mkdir(path("directory.conf"), 0o755),
				os.Symlink("directory.conf", path("dirlink.conf")),
				syscall.Mkfifo(path("fifo.conf"), 0o644)); err != nil {
				t.Fatal(err)
			}
		}, []Interface{"link", "regular"}, nil},
		"order and limit": {func(t *testing.T, directory string) {
			for _, name := range []string{"Zulu", "beta", "alpha", "Beta", "zebra"} {
				if err := os.WriteFile(filepath.Join(directory, name+".conf"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}, []Interface{"alpha", "Beta", "beta"}, []Interface{"zebra", "Zulu"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			directory := t.TempDir()
			tc.prepare(t, directory)
			cmd := h.helperCommand()
			cmd.Env = append(cmd.Env, configurationsVariable+"="+directory)
			c := h.startCommand(cmd)
			if !slices.Equal(c.Managed(), tc.managed) || !slices.Equal(c.Unused(), tc.unused) {
				t.Errorf("managed %q, unused %q, want %q, %q", c.Managed(), c.Unused(), tc.managed, tc.unused)
			}
		})
	}
}

func TestSwitchBetweenOwnLinks(t *testing.T) {
	h := newHost(t)
	c := h.start()
	h.activate(c, WG0)
	h.activate(c, WG1)
	h.requireLinks(map[Interface]int{WG1: 102})
	if link, ok := c.Active(); !ok || link != (Link{WG1, 102}) {
		t.Errorf("Active() = %v, %v", link, ok)
	}
	if conflicts, err := c.Conflicts(); err != nil || len(conflicts) != 0 {
		t.Errorf("Conflicts() = %v, %v", conflicts, err)
	}
	if err := c.Close(); err != nil {
		t.Errorf("Close() = %v", err)
	}
	h.requireCalls("up:wg0", "down:wg0", "up:wg1", "down:wg1")
	h.requireLinks(nil)
}

func TestForeignLinkIsNeverTouched(t *testing.T) {
	t.Run("before activation", func(t *testing.T) {
		h := newHost(t)
		h.addForeignLink(WG1, "7")
		c := h.start()
		_, err := c.Activate(WG0)
		requireConflict(t, err, WG1)
		if conflicts, err := c.Conflicts(); err != nil || !slices.Equal(conflicts, []Interface{WG1}) {
			t.Errorf("Conflicts() = %v, %v", conflicts, err)
		}
		c.Close()
		h.requireCalls()
		h.requireLinks(map[Interface]int{WG1: 7})
	})
	t.Run("beside the own link", func(t *testing.T) {
		h := newHost(t)
		c := h.start()
		h.activate(c, WG0)
		h.addForeignLink(WG1, "7")
		_, err := c.Activate(WG0)
		requireConflict(t, err, WG1)
		h.requireLinks(map[Interface]int{WG0: 101, WG1: 7})
		c.Close()
		h.requireCalls("up:wg0", "down:wg0")
		h.requireLinks(map[Interface]int{WG1: 7})
	})
	t.Run("recreated under the own name", func(t *testing.T) {
		h := newHost(t)
		c := h.start()
		h.activate(c, WG0)
		h.addForeignLink(WG0, "7")
		if _, ok := c.Active(); ok {
			t.Error("a link of another process is reported as active")
		}
		_, err := c.Activate(WG1)
		requireConflict(t, err, WG0)
		c.Close()
		h.requireCalls("up:wg0")
		h.requireLinks(map[Interface]int{WG0: 7})
	})
	t.Run("beyond the limit is no conflict", func(t *testing.T) {
		h := newHost(t)
		h.configure("wg2", "wg3")
		h.addForeignLink("wg3", "7")
		c := h.start()
		h.activate(c, WG0)
		if conflicts, err := c.Conflicts(); err != nil || len(conflicts) != 0 {
			t.Errorf("Conflicts() = %v, %v", conflicts, err)
		}
		c.Close()
		h.requireCalls("up:wg0", "down:wg0")
		h.requireLinks(map[Interface]int{"wg3": 7})
	})
	const raise = "echo 7 > \"$state/links/wg0\"; "
	for name, script := range map[string]string{
		"appears just before wg-quick up": raise + "echo \"wg-quick: \\`wg0' already exists\" >&2; exit 1",
		"appears after wg-quick up could not create a link": "echo '[#] ip link add dev wg0 type wireguard' >&2; " +
			"echo 'RTNETLINK answers: Operation not permitted' >&2; " + raise + "exit 1",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.on("up", WG0, script)
			c := h.start()
			_, err := c.Activate(WG0)
			requireConflict(t, err, WG0)
			c.Close()
			h.requireCalls("up:wg0")
			h.requireLinks(map[Interface]int{WG0: 7})
		})
	}
}

func TestDownFailure(t *testing.T) {
	t.Run("link left", func(t *testing.T) {
		h := newHost(t)
		h.on("down", WG0, "echo 'RTNETLINK answers: Operation not permitted' >&2; exit 1")
		c := h.start()
		h.activate(c, WG0)
		for _, call := range []func() error{
			func() error { _, err := c.Activate(WG1); return err },
			c.Close,
		} {
			var down *DownError
			if err := call(); !errors.As(err, &down) || down.Interface != WG0 ||
				!strings.Contains(down.Reason, "RTNETLINK answers: Operation not permitted") {
				t.Errorf("error = %v", err)
			}
			if link, _ := c.Active(); link != (Link{WG0, 101}) {
				t.Errorf("Active() = %v", link)
			}
		}
		h.requireCalls("up:wg0", "down:wg0", "down:wg0")
	})
	t.Run("link gone", func(t *testing.T) {
		h := newHost(t)
		h.on("down", WG0, "remove wg0; exit 1")
		c := h.start()
		h.activate(c, WG0)
		warnings, err := c.Activate(WG1)
		if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "wg-quick down wg0") {
			t.Errorf("Activate() = %q, %v", warnings, err)
		}
		h.requireLinks(map[Interface]int{WG1: 102})
	})
}

func TestUpFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		script string
		calls  []string
	}{
		"rolled back":     {"create wg0; remove wg0; exit 1", []string{"up:wg0"}},
		"link left":       {"create wg0; exit 1", []string{"up:wg0", "down:wg0"}},
		"too slow":        {"trap 'remove wg0; exit' TERM; create wg0; sleep 60", []string{"up:wg0"}},
		"too slow, stuck": {"create wg0; sleep 60", []string{"up:wg0", "down:wg0"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.on("up", WG0, tc.script)
			cmd := h.helperCommand()
			cmd.Env = append(cmd.Env, upTimeoutVariable+"=1s")
			c := h.startCommand(cmd)
			var up *UpError
			if _, err := c.Activate(WG0); !errors.As(err, &up) || up.Interface != WG0 {
				t.Errorf("Activate() = %v, want UpError", err)
			}
			h.requireCalls(tc.calls...)
			h.requireLinks(nil)
			h.activate(c, WG1)
		})
	}
}

// The link that exists after these failures cannot be proved to be own.
func TestDoubtfulLinkAfterUpFailureIsLeftAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		script string
		index  int
	}{
		"raised by another process after the rollback": {
			"create wg0; remove wg0; echo 7 > \"$state/links/wg0\"; exit 1", 7},
		"truncated output": {
			"create wg0; echo '[#] hook' >&2; head -c 100000 /dev/zero | tr '\\0' x >&2; exit 1", 101},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.on("up", WG0, tc.script)
			c := h.start()
			var up *UpError
			if _, err := c.Activate(WG0); !errors.As(err, &up) || up.Interface != WG0 {
				t.Errorf("Activate() = %v, want UpError", err)
			}
			if conflicts, err := c.Conflicts(); err != nil || !slices.Equal(conflicts, []Interface{WG0}) {
				t.Errorf("Conflicts() = %v, %v", conflicts, err)
			}
			if err := c.Close(); err != nil {
				t.Errorf("Close() = %v", err)
			}
			h.requireCalls("up:wg0")
			h.requireLinks(map[Interface]int{WG0: tc.index})
		})
	}
}

func TestCloseInterruptsActivation(t *testing.T) {
	h := newHost(t)
	h.on("up", WG0, `trap 'remove wg0; exit' TERM; create wg0; echo 1 > "$state/upping"; sleep 60`)
	c := h.start()
	result := make(chan error, 1)
	go func() { _, err := c.Activate(WG0); result <- err }()
	h.waitFor("upping")
	if err := c.Close(); err != nil {
		t.Errorf("Close() = %v", err)
	}
	if err := <-result; err == nil {
		t.Error("the interrupted activation succeeded")
	}
	h.requireCalls("up:wg0")
	h.requireLinks(nil)
}

// rawHelper is a helper whose pipes the test controls itself.
type rawHelper struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	lines  *bufio.Reader
	// out holds the lines read so far; err is complete once the process was awaited.
	out, err bytes.Buffer
}

func (h *host) startRaw() *rawHelper {
	h.t.Helper()
	r := &rawHelper{t: h.t, cmd: h.helperCommand()}
	r.stdin, _ = r.cmd.StdinPipe()
	r.stdout, _ = r.cmd.StdoutPipe()
	r.cmd.Stderr = &r.err
	if err := r.cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { r.stdin.Close(); r.cmd.Wait() })
	r.lines = bufio.NewReader(r.stdout)
	r.next()
	return r
}

func (r *rawHelper) next() string {
	r.t.Helper()
	line, err := r.lines.ReadString('\n')
	if err != nil {
		r.t.Fatal(err)
	}
	r.out.WriteString(line)
	return line
}

func (r *rawHelper) send(line string) {
	r.t.Helper()
	if _, err := io.WriteString(r.stdin, line+"\n"); err != nil {
		r.t.Fatal(err)
	}
}

func TestCleanupWithoutClient(t *testing.T) {
	closeStdin := func(r *rawHelper) { r.stdin.Close() }
	send := func(sig syscall.Signal) func(*rawHelper) {
		return func(r *rawHelper) { r.cmd.Process.Signal(sig) }
	}
	for name, end := range map[string]func(*rawHelper){
		"stdin closed": closeStdin,
		"SIGINT":       send(syscall.SIGINT),
		"SIGTERM":      send(syscall.SIGTERM),
		"SIGHUP":       send(syscall.SIGHUP),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.on("down", WG0, "remove wg0; echo output; echo output >&2; rm -f \"$state/links/none\"")
			r := h.startRaw()
			r.send(`{"op":"activate","interface":"wg0"}`)
			r.next()
			r.stdout.Close()
			end(r)
			r.cmd.Wait()
			h.requireCalls("up:wg0", "down:wg0")
			h.requireLinks(nil)
		})
	}
}

func TestHelperRejectsOtherRequests(t *testing.T) {
	h := newHost(t)
	h.configure("wg2", "wg3")
	r := h.startRaw()
	h.configure("added") // The first in the order, but the list is read once.
	for _, line := range []string{
		`{"op":"activate","interface":"wg3"}`, // Configured, but beyond the limit.
		`{"op":"activate","interface":"added"}`,
		`{"op":"activate","interface":"../wg0"}`,
		`{"op":"activate"}`,
		`{"op":"down","interface":"wg0"}`,
		`{"op":"peer","interface":"wg0"}`,
		`{"op":"activate","interface":"wg0","command":"id"}`,
		`{"op":"activate","interface":"wg0"} {}`,
		`wg0`,
	} {
		r.send(line)
		if reply := r.next(); !strings.Contains(reply, `"kind":"rejected"`) {
			t.Errorf("reply to %s = %s", line, reply)
		}
	}
	h.requireCalls()
	r.send(`{"op":"activate","interface":"wg0"}`)
	r.next()
	h.requireLinks(map[Interface]int{WG0: 101})
}

func TestKeysNeverLeaveHelper(t *testing.T) {
	const key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	for name, tc := range map[string]struct{ output, reported string }{
		"unrecognised config line": {"Line unrecognized: `PrivateKeyy=" + key + "'\nConfiguration parsing error", "Line unrecognized"},
		"invalid key":              {"Key is not the correct length or format: `" + key + "'", "Key is not the correct length"},
		"key with a quote":         {"Key is not the correct length or format: `x' " + key + "'", "Key is not the correct length"},
		"hook output":              {"[#] wg set wg0 private-key " + key + "\nprivate key: " + key, "у терміналі"},
		"hook imitating a message": {"Configuration parsing error " + key, "у терміналі"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			fail := "cat <<'END' >&2\n" + tc.output + "\nEND\ncat \"$state/message\"\nexit 1"
			h.write("message", tc.output)
			h.write("configurations/wg0.conf", "[Interface]\nPrivateKey = "+key+"\n")
			h.on("up", WG0, fail)
			h.on("down", WG1, fail)
			r := h.startRaw()
			replies := []string{}
			r.send(`{"op":"activate","interface":"wg0"}`)
			replies = append(replies, r.next())
			r.send(`{"op":"activate","interface":"wg1"}`)
			r.next()
			r.stdin.Close()
			replies = append(replies, r.next())
			r.cmd.Wait()
			for _, reply := range replies {
				if !strings.Contains(reply, tc.reported) {
					t.Errorf("reply %s does not contain %q", reply, tc.reported)
				}
			}
			if all := r.out.String() + r.err.String(); strings.Contains(all, key[:8]) || strings.Contains(all, key[len(key)-8:]) {
				t.Errorf("key left the helper: %s", all)
			}
		})
	}
}

func TestPeer(t *testing.T) {
	h := newHost(t)
	h.command("wg", `#!/bin/sh
case "$*" in
"show wg0 endpoints") printf 'OLDKEY\t198.51.100.1:1\nNEWKEY\t[2001:db8::1]:51820\n' ;;
"show wg0 latest-handshakes") printf 'OLDKEY\t0\nNEWKEY\t1700000000\n' ;;
*) exit 1 ;;
esac
`)
	c := h.start()
	if _, err := c.Peer(context.Background()); err == nil {
		t.Error("Peer() succeeded without an active link")
	}
	h.activate(c, WG0)
	peer, err := c.Peer(context.Background())
	want := Peer{Endpoint: "[2001:db8::1]:51820", LatestHandshake: time.Unix(1700000000, 0)}
	if err != nil || peer != want {
		t.Errorf("Peer() = %v, %v, want %v", peer, err, want)
	}
}

func TestStartRefused(t *testing.T) {
	h := newHost(t)
	var terminal bytes.Buffer
	cmd := exec.Command("sh", "-c", "echo 'sudo: refused' >&2; exit 1")
	if _, err := start(context.Background(), cmd, &terminal, directoryLinks(h.state)); err == nil {
		t.Error("start succeeded")
	}
	if terminal.String() != "sudo: refused\n" {
		t.Errorf("terminal = %q", terminal.String())
	}
}

func TestHelperLossDuringActivation(t *testing.T) {
	const upping = `echo 1 > "$state/upping"; sleep 1`
	for name, tc := range map[string]struct {
		script string
		// before is the interface that is up when the activation of wg0 starts.
		before Interface
		want   Interface
	}{
		"before the link is created":                   {script: upping},
		"after the link is created":                    {script: "create wg0; " + upping, want: WG0},
		"after another link was replaced":              {script: "create wg0; " + upping, before: WG1, want: WG0},
		"after a link of the same name was replaced":   {script: "create wg0; " + upping, before: WG0, want: WG0},
		"before a link of the same name was recreated": {script: upping, before: WG0},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			cmd := h.helperCommand()
			c := h.startCommand(cmd)
			if tc.before != "" {
				h.activate(c, tc.before)
			}
			h.on("up", WG0, tc.script)
			result := make(chan error, 1)
			go func() { _, err := c.Activate(WG0); result <- err }()
			h.waitFor("upping")
			cmd.Process.Kill()
			<-c.Done()
			if err := <-result; !errors.Is(err, ErrHelperLost) {
				t.Errorf("Activate() = %v", err)
			}
			if err := c.Close(); !errors.Is(err, ErrHelperLost) {
				t.Errorf("Close() = %v", err)
			}
			if name, possible := c.PossiblyLeftUp(); name != tc.want || possible != (tc.want != "") {
				t.Errorf("PossiblyLeftUp() = %q, %v, want %q", name, possible, tc.want)
			}
			if link, ok := c.Active(); ok {
				t.Errorf("Active() = %v", link)
			}
		})
	}
	t.Run("not after its result is known", func(t *testing.T) {
		h := newHost(t)
		cmd := h.helperCommand()
		c := h.startCommand(cmd)
		h.activate(c, WG0)
		cmd.Process.Kill()
		<-c.Done()
		if name, possible := c.PossiblyLeftUp(); possible {
			t.Errorf("PossiblyLeftUp() = %q", name)
		}
		if link, _ := c.Active(); link != (Link{WG0, 101}) {
			t.Errorf("Active() = %v", link)
		}
	})
}
