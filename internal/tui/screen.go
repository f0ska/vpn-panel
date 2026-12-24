// Package tui draws the state of the session and turns keys into requests.
//
// Everything on the screen is user-facing and therefore Ukrainian.
package tui

import (
	"os"
	"sync"

	tea "charm.land/bubbletea/v2"

	"vpn-panel/internal/session"
)

// Connection is what the screen needs of session.Session.
type Connection interface {
	State() session.State
	Updates() <-chan struct{}
	Done() <-chan struct{}
	Switch(session.Interface)
	Restart()
	AnswerPrompt(id int, answer string)
	CancelPrompt(id int)
}

// ExitRequest tells which key asked the program to exit.
type ExitRequest int

const (
	ExitQuit ExitRequest = iota
	ExitInterrupt
)

// Screen is the full-screen interface. It never closes by itself on a key: it
// reports the request and stays open until Close.
type Screen struct {
	program *tea.Program
	opened  chan struct{}
	exits   chan ExitRequest
}

// New creates a screen that offers the given interfaces in their order and shows
// socksPort as the port of the SOCKS proxy.
func New(interfaces []session.Interface, socksPort int) *Screen {
	// Bubble Tea would write key presses, and so prompt answers, to this file.
	os.Unsetenv("TEA_TRACE")

	s := &Screen{opened: make(chan struct{}), exits: make(chan ExitRequest, 1)}
	open := sync.OnceFunc(func() { close(s.opened) })
	// The program handles signals itself, so that they take its exit path.
	s.program = tea.NewProgram(newModel(interfaces, socksPort, open, s.exits), tea.WithoutSignalHandler())
	return s
}

// Run shows the screen until Close or a failure and restores the terminal.
func (s *Screen) Run() error {
	_, err := s.program.Run()
	return err
}

// Opened is closed once the screen is open.
func (s *Screen) Opened() <-chan struct{} { return s.opened }

// Show connects the open screen to the session.
func (s *Screen) Show(c Connection) { s.program.Send(connected{c}) }

// ExitRequests delivers the first key press that asks to exit.
func (s *Screen) ExitRequests() <-chan ExitRequest { return s.exits }

// Close makes Run return. The screen must have been opened.
func (s *Screen) Close() { s.program.Quit() }
