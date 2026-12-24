package wireguard

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

const (
	maxOutput = 64 << 10
	// outputGrace bounds the wait for output after wg-quick has exited, because
	// a background process started by a hook can keep the pipe open.
	outputGrace = 500 * time.Millisecond
)

type wgQuickRun struct {
	output string
	// complete means that output holds everything that was printed.
	complete bool
	// err is nil only if wg-quick exited with status 0 and was not terminated.
	err error
}

// runWgQuick runs wg-quick to its end. Cancelling ctx sends one SIGTERM to its
// process group, which makes "wg-quick up" roll back; the rollback is awaited.
func runWgQuick(ctx context.Context, action string, name Interface) wgQuickRun {
	reader, writer, err := os.Pipe()
	if err != nil {
		return wgQuickRun{err: err}
	}
	cmd := exec.Command("wg-quick", action, string(name))
	cmd.Stdout, cmd.Stderr = writer, writer
	// An own session keeps terminal signals and terminal access away from
	// wg-quick and its hooks.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	writer.Close()
	if err != nil {
		reader.Close()
		return wgQuickRun{err: err}
	}

	output := collectOutput(reader)
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	select {
	case err = <-exited:
	case <-ctx.Done():
		group := -cmd.Process.Pid
		syscall.Kill(group, syscall.SIGTERM)
		syscall.Kill(group, syscall.SIGCONT)
		<-exited
		err = fmt.Errorf("перервано: %w", context.Cause(ctx))
	}
	run := wgQuickRun{err: err}
	run.output, run.complete = output.wait(outputGrace)
	return run
}

// outputCollector keeps the beginning of the output. It reads until the last
// writer closes the pipe, so that a surviving background process neither blocks
// nor gets SIGPIPE.
type outputCollector struct {
	mu        sync.Mutex
	data      []byte
	truncated bool
	eof       chan struct{}
}

func collectOutput(reader *os.File) *outputCollector {
	c := &outputCollector{eof: make(chan struct{})}
	go func() {
		defer close(c.eof)
		defer reader.Close()
		buffer := make([]byte, 4096)
		for {
			n, err := reader.Read(buffer)
			c.mu.Lock()
			kept := min(n, maxOutput-len(c.data))
			c.data = append(c.data, buffer[:kept]...)
			c.truncated = c.truncated || kept < n
			c.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return c
}

func (c *outputCollector) wait(grace time.Duration) (output string, complete bool) {
	ended := false
	select {
	case <-c.eof:
		ended = true
	case <-time.After(grace):
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.data), ended && !c.truncated
}
