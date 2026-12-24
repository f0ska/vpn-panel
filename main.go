// Command vpn-panel keeps a WireGuard VPN and an SSH SOCKS tunnel through it
// running and shows both on one screen.
//
// Messages to the user are Ukrainian.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"vpn-panel/internal/session"
	"vpn-panel/internal/tui"
	"vpn-panel/internal/tunnel"
	"vpn-panel/internal/wireguard"
)

const (
	exitFailure = 1
	exitUsage   = 2

	// signalGrace is how long a signal may arrive after another consequence of
	// its cause: a signal to the process group also ends the helper, and a closed
	// terminal also ends the screen.
	signalGrace = 200 * time.Millisecond
)

// configurations is where wg-quick finds a configuration by the name of its
// interface. Only tests change it.
var configurations = "/etc/wireguard"

func main() { os.Exit(run()) }

func run() int {
	if tunnel.AskpassRequested() {
		return tunnel.RunAskpass()
	}
	if len(os.Args) == 2 && os.Args[1] == wireguard.HelperArgument {
		return wireguard.RunHelper(configurations)
	}
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "Програма не приймає аргументів.")
		return exitUsage
	}
	if err := checkEnvironment(); err != nil {
		return fail(err)
	}

	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	client, code := startHelper(signals)
	if client == nil {
		return code
	}
	return runScreen(client, signals)
}

// checkEnvironment finds what would make the program useless, before sudo asks
// for a password.
func checkEnvironment() error {
	for _, file := range []*os.File{os.Stdin, os.Stdout} {
		info, err := file.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice == 0 {
			return errors.New("програму потрібно запускати в терміналі")
		}
	}
	for _, command := range []string{"sudo", "ssh", "resolvectl"} {
		if _, err := exec.LookPath(command); err != nil {
			return fmt.Errorf("не знайдено команду %s", command)
		}
	}
	return nil
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "vpn-panel: %v\n", err)
	return exitFailure
}

// startHelper returns the exit code instead of a client if sudo fails or a
// signal arrives.
func startHelper(signals <-chan os.Signal) (*wireguard.Client, int) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var client *wireguard.Client
	var err error
	started := make(chan struct{})
	go func() {
		defer close(started)
		client, err = wireguard.Start(ctx, os.Stderr)
	}()

	select {
	case <-started:
		if err == nil {
			return client, 0
		}
		if sig := pendingSignal(signals); sig != nil {
			return nil, signalCode(sig)
		}
		return nil, fail(err)
	case sig := <-signals:
		cancel()
		<-started
		if client != nil {
			client.Close()
		}
		return nil, signalCode(sig)
	}
}

// runScreen opens the screen, runs the session on it and closes both, in the
// reverse order.
func runScreen(client *wireguard.Client, signals <-chan os.Signal) int {
	screen := tui.New(client.Managed(), tunnel.Port)
	var screenErr error
	screenEnded := make(chan struct{})
	go func() {
		defer close(screenEnded)
		screenErr = screen.Run()
	}()
	select {
	case <-screen.Opened():
	case <-screenEnded:
		sig := pendingSignal(signals)
		client.Close()
		if sig != nil {
			return signalCode(sig)
		}
		return fail(fmt.Errorf("не вдалося відкрити екран: %w", screenErr))
	}

	connection := session.Start(client, tunnel.New())
	screen.Show(connection)
	code, signalled := 0, false
	select {
	case request := <-screen.ExitRequests():
		if request == tui.ExitInterrupt {
			code = signalCode(syscall.SIGINT)
		}
	case sig := <-signals:
		code, signalled = signalCode(sig), true
	case <-connection.Done():
		code = exitFailure
	case <-screenEnded:
		code = exitFailure
	}
	if code == exitFailure {
		if sig := pendingSignal(signals); sig != nil {
			code, signalled = signalCode(sig), true
		}
	}

	result := connection.Close()
	screen.Close()
	<-screenEnded
	if screenErr != nil && !signalled {
		code = fail(fmt.Errorf("помилка екрана: %w", screenErr))
	}
	reportResult(os.Stderr, result, signalled)
	return code
}

// pendingSignal returns nil if no signal arrives within signalGrace.
func pendingSignal(signals <-chan os.Signal) os.Signal {
	select {
	case sig := <-signals:
		return sig
	case <-time.After(signalGrace):
		return nil
	}
}

// signalCode is the exit code a shell reports for a process ended by the signal.
func signalCode(sig os.Signal) int { return 128 + int(sig.(syscall.Signal)) }

// reportResult tells what went wrong at the end of the session.
func reportResult(w io.Writer, result session.Result, signalled bool) {
	// A signal to the whole process group ends the helper too, which is no fault
	// as long as it has cleaned up.
	expected := signalled && errors.Is(result.Err, wireguard.ErrHelperLost) &&
		result.LeftUp == "" && result.PossiblyLeftUp == ""
	if result.Err != nil && !expected {
		fmt.Fprintf(w, "vpn-panel: %v\n", result.Err)
	}
	if result.LeftUp != "" {
		fmt.Fprintf(w, "Інтерфейс %s залишився піднятим. Щоб опустити його, виконайте: sudo wg-quick down %[1]s\n",
			result.LeftUp)
	}
	if result.PossiblyLeftUp != "" {
		fmt.Fprintf(w, "Інтерфейс %s міг залишитися піднятим після перерваного запуску, хоча його міг підняти й інший процес. "+
			"Щоб опустити його, виконайте: sudo wg-quick down %[1]s\n", result.PossiblyLeftUp)
	}
}
