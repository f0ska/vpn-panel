package tui

import (
	"strconv"
	"strings"
	"time"
	"unicode"

	tea "charm.land/bubbletea/v2"

	"vpn-panel/internal/session"
)

const (
	// tickInterval is shorter than a second, so that countdowns do not skip values.
	tickInterval = 250 * time.Millisecond
	// typingPause ends the typing of an answer. When a prompt closes by itself,
	// the rest of the answer must not act as commands.
	typingPause = time.Second
)

type (
	connected struct{ Connection }
	// changed means that the state of the session has changed.
	changed struct{}
	ended   struct{}
	tick    time.Time
)

type model struct {
	open  func()
	exits chan<- ExitRequest
	// interfaces are the ones to choose from; the key of each is its position.
	interfaces []session.Interface
	// socksPort is only displayed.
	socksPort int

	// connection is nil until the session starts.
	connection    Connection
	state         session.State
	now           time.Time
	width, height int
	// exiting is set by the key that asks to exit.
	exiting bool
	// answer is what has been typed for the prompt answerFor.
	answer    []rune
	answerFor int
	// typedAt is when a key was last typed for a prompt.
	typedAt time.Time
}

func newModel(interfaces []session.Interface, socksPort int, open func(), exits chan<- ExitRequest) *model {
	return &model{open: open, exits: exits, interfaces: interfaces, socksPort: socksPort, now: time.Now()}
}

func (m *model) Init() tea.Cmd {
	// Bubble Tea runs this command after it has taken over the terminal.
	return tea.Batch(func() tea.Msg { m.open(); return nil }, nextTick())
}

func nextTick() tea.Cmd {
	return tea.Tick(tickInterval, func(at time.Time) tea.Msg { return tick(at) })
}

func (m *model) waitForChange() tea.Cmd {
	c := m.connection
	return func() tea.Msg {
		select {
		case <-c.Updates():
			return changed{}
		case <-c.Done():
			return ended{}
		}
	}
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tick:
		m.now = time.Time(msg)
		return m, nextTick()
	case connected:
		m.connection = msg.Connection
		m.refresh()
		return m, m.waitForChange()
	case changed:
		m.refresh()
		return m, m.waitForChange()
	case ended:
		m.refresh()
	case tea.PasteMsg:
		if m.answerable() {
			line, _, _ := strings.Cut(msg.Content, "\n")
			m.typeAnswer(line)
		}
	case tea.KeyPressMsg:
		m.pressKey(tea.Key(msg))
	}
	return m, nil
}

func (m *model) refresh() {
	m.state = m.connection.State()
	m.now = time.Now()
	if m.state.Prompt == nil || m.state.Prompt.ID != m.answerFor {
		m.clearAnswer()
	}
	if m.state.Prompt != nil {
		m.answerFor = m.state.Prompt.ID
	}
}

func (m *model) closing() bool { return m.exiting || m.state.Closing }

func (m *model) pressKey(key tea.Key) {
	if m.closing() {
		return
	}
	// "с" is the Cyrillic letter on the same key.
	if key.Mod.Contains(tea.ModCtrl) && (key.Code == 'c' || key.Code == 'с') {
		m.exit(ExitInterrupt)
		return
	}
	if m.state.Prompt != nil {
		m.typedAt = m.now
		m.pressPromptKey(key)
		return
	}
	if m.now.Sub(m.typedAt) < typingPause {
		m.typedAt = m.now
		return
	}
	if key.IsRepeat || key.Mod&(tea.ModCtrl|tea.ModAlt|tea.ModMeta|tea.ModSuper|tea.ModHyper) != 0 {
		return
	}
	// The Cyrillic letters are on the same keys in the Ukrainian layout.
	command := strings.ToLower(key.Text)
	if command == "q" || command == "й" {
		m.exit(ExitQuit)
	}
	if m.connection == nil {
		return
	}
	if command == "r" || command == "к" {
		m.connection.Restart()
	}
	for i, name := range m.interfaces {
		if command == interfaceKey(i) {
			m.connection.Switch(name)
		}
	}
}

// interfaceKey is the key that switches to the interface at the given index.
func interfaceKey(index int) string { return strconv.Itoa(index + 1) }

func (m *model) exit(request ExitRequest) {
	m.exiting = true
	m.exits <- request
}

func (m *model) pressPromptKey(key tea.Key) {
	id := m.state.Prompt.ID
	switch {
	case key.Code == tea.KeyEscape:
		m.connection.CancelPrompt(id)
		m.clearAnswer()
	case !m.answerable():
	case key.Code == tea.KeyEnter || key.Code == tea.KeyKpEnter:
		m.connection.AnswerPrompt(id, string(m.answer))
		m.clearAnswer()
	case key.Code == tea.KeyBackspace:
		if len(m.answer) > 0 {
			m.answer = m.answer[:len(m.answer)-1]
		}
	case key.Code == 'u' && key.Mod.Contains(tea.ModCtrl):
		m.clearAnswer()
	default:
		m.typeAnswer(key.Text)
	}
}

// answerable reports whether a prompt is open that takes an answer.
func (m *model) answerable() bool {
	return !m.closing() && m.state.Prompt != nil && !m.state.Prompt.Notice
}

func (m *model) typeAnswer(text string) {
	for _, r := range text {
		if !unicode.IsControl(r) {
			m.answer = append(m.answer, r)
		}
	}
}

func (m *model) clearAnswer() {
	clear(m.answer)
	m.answer = m.answer[:0]
}
