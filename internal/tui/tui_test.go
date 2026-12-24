package tui

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"vpn-panel/internal/session"
)

// wg0 and wg1 are the interfaces of a test screen unless a test names others.
const (
	wg0 session.Interface = "wg0"
	wg1 session.Interface = "wg1"
)

var testNow = time.Date(2026, 12, 24, 23, 18, 47, 0, time.UTC)

// fakeConnection records the requests of the screen.
type fakeConnection struct {
	state    session.State
	requests []string
}

func (c *fakeConnection) State() session.State     { return c.state }
func (c *fakeConnection) Updates() <-chan struct{} { return nil }
func (c *fakeConnection) Done() <-chan struct{}    { return nil }
func (c *fakeConnection) Switch(name session.Interface) {
	c.requests = append(c.requests, "switch "+string(name))
}
func (c *fakeConnection) Restart() { c.requests = append(c.requests, "restart") }
func (c *fakeConnection) AnswerPrompt(id int, answer string) {
	c.requests = append(c.requests, fmt.Sprintf("answer %d %q", id, answer))
}
func (c *fakeConnection) CancelPrompt(id int) {
	c.requests = append(c.requests, fmt.Sprintf("cancel %d", id))
}

type testScreen struct {
	t          *testing.T
	model      *model
	connection *fakeConnection
	exits      chan ExitRequest
}

func newTestScreen(t *testing.T, state session.State, width, height int) *testScreen {
	return newInterfaceScreen(t, []session.Interface{wg0, wg1}, state, width, height)
}

func newInterfaceScreen(t *testing.T, interfaces []session.Interface, state session.State, width, height int) *testScreen {
	s := newUnconnectedScreen(t, interfaces, width, height)
	s.model.Update(connected{s.connection})
	s.show(state)
	return s
}

func newUnconnectedScreen(t *testing.T, interfaces []session.Interface, width, height int) *testScreen {
	s := &testScreen{t: t, connection: &fakeConnection{}, exits: make(chan ExitRequest, 1)}
	s.model = newModel(interfaces, 8888, func() {}, s.exits)
	s.model.Update(tea.WindowSizeMsg{Width: width, Height: height})
	return s
}

func (s *testScreen) show(state session.State) {
	s.connection.state = state
	s.model.Update(changed{})
	s.model.Update(tick(testNow))
}

var styling = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// lines returns the screen without styling and checks that it fills the terminal.
func (s *testScreen) lines() []string {
	s.t.Helper()
	lines := strings.Split(styling.ReplaceAllString(s.model.View().Content, ""), "\n")
	if len(lines) != s.model.height {
		s.t.Errorf("%d lines at %d×%d", len(lines), s.model.width, s.model.height)
	}
	for i, line := range lines {
		if width := lipgloss.Width(line); width != s.model.width {
			s.t.Errorf("line %d has %d cells at %d×%d: %q", i, width, s.model.width, s.model.height, line)
		}
	}
	return lines
}

func (s *testScreen) requireLine(parts ...string) {
	s.t.Helper()
	lines := s.lines()
	if !slices.ContainsFunc(lines, func(line string) bool {
		return !slices.ContainsFunc(parts, func(part string) bool { return !strings.Contains(line, part) })
	}) {
		s.t.Errorf("no line contains all of %q:\n%s", parts, strings.Join(lines, "\n"))
	}
}

func workingState() session.State {
	state := session.State{
		Active: wg0, VPN: session.VPNWorking, Tunnel: session.TunnelWorking,
		SOCKSCheck:      session.CheckPassed,
		ExternalIP:      netip.MustParseAddr("203.100.113.142"),
		SessionStart:    testNow.Add(-(2*time.Hour + 18*time.Minute + 43*time.Second)),
		Ping:            23 * time.Millisecond,
		Endpoint:        "255.255.255.255:51820",
		LatestHandshake: testNow.Add(-24 * time.Second),
		Addresses:       []string{"192.0.2.224/32"},
		DNS: &session.DNS{Servers: []string{"192.0.2.1"}, Scopes: []string{"DNS"}, DNSOverTLS: "no",
			DNSSEC: "no", Domains: []string{"~corp.example", "~internal.example"}},
		Traffic: session.Traffic{Known: true, RXTotal: 5175435592, TXTotal: 851443712,
			RXRates: []float64{500000, 1300234}, TXRates: []float64{0, 325058}},
	}
	for i := range 100 {
		state.Log = append(state.Log, session.Entry{Time: testNow, Source: session.SourceSOCKS,
			Level: session.LevelInfo, Message: fmt.Sprintf("подія %02d", i)})
	}
	return state
}

func TestLayout(t *testing.T) {
	// measure returns the number of log entries and the width of the graphs.
	measure := func(width, height int) (entries, graphWidth int) {
		s := newTestScreen(t, workingState(), width, height)
		for _, parts := range [][]string{
			{"vpn", "автоматичне відновлення ● увімкнено"},
			{"1 wg0", "2 wg1", "Endpoint", "255.255.255.255:51820", "SOCKS", "● працює"},
			{"WireGuard", "● активний", "192.0.2.224/32", "*:8888"},
			{"Сесія", "02:18:43", "24 с тому", "203.100.113.142"},
			{"Пінг", "23 мс", "Перевірка", "успішна"},
			{"↓ RX 1.24 МіБ/с", "● DNS"},
			{"2 МіБ/с"},
			{"↑ TX 317 КіБ/с"},
			{"Отримано 4.82 ГіБ", "Надіслано 812 МіБ"},
			{"DNS Servers", "192.0.2.1"},
			{"~corp.example"},
			{"~internal.example"},
			{"23:18:47", "SOCKS", "INFO", "подія 99"},
			{"1 wg0", "2 wg1", "R Перезапуск SOCKS", "Q Вихід"},
		} {
			s.requireLine(parts...)
		}
		for _, line := range s.lines() {
			if strings.Contains(line, "подія") {
				entries++
			}
			dots := strings.Count(line, "") - 1 - len([]rune(strings.Map(func(r rune) rune {
				if r >= 0x2800 && r <= 0x28ff {
					return -1
				}
				return r
			}, line)))
			graphWidth = max(graphWidth, dots)
		}
		return entries, graphWidth
	}

	entries, graphWidth := measure(80, 24)
	if entries < 4 {
		t.Errorf("%d log entries at the minimum size", entries)
	}
	if _, wider := measure(140, 24); wider != graphWidth+60 {
		t.Errorf("60 more columns widen the graph from %d to %d", graphWidth, wider)
	}
	tall, _ := measure(80, 40)
	if taller, _ := measure(80, 60); tall <= entries || taller != tall+20 {
		t.Errorf("log entries at heights 24, 40 and 60: %d, %d, %d", entries, tall, taller)
	}
}

func TestInterfaces(t *testing.T) {
	const long0, long1, long2 = "office-kyiv-001", "office-kyiv-002", "office-lviv-001"
	for name, test := range map[string]struct {
		interfaces []session.Interface
		width      int
		// pane and footer are the texts at the start of their lines.
		pane, footer string
	}{
		"one":            {[]session.Interface{"wg0"}, 80, " 1 wg0  ", " 1 wg0  R "},
		"two short":      {[]session.Interface{"wg0", "wg1"}, 80, " 1 wg0   2 wg1       │", " 1 wg0  2 wg1  R "},
		"three short":    {[]session.Interface{"wg0", "wg1", "wg2"}, 80, " 1 wg0  2 wg1  3 wg2 │", " 1 wg0  2 wg1  3 wg2  R "},
		"one long":       {[]session.Interface{long0}, 80, " 1 " + long0 + " ", " 1 " + long0 + "  R "},
		"two long":       {[]session.Interface{long0, long1}, 80, " 1 office…  2 offic… │", " 1 " + long0 + "  2 " + long1 + "  R "},
		"three long":     {[]session.Interface{long0, long1, long2}, 80, " 1 of…  2 of…  3 of… │", " 1 " + long0 + "  2 " + long1 + "  3 " + long2 + "  R Перезапуск  Q Вихід"},
		"long and short": {[]session.Interface{"a", long0, "wg0"}, 80, " 1 a  2 offi…  3 wg0 │", " 1 a  2 " + long0 + "  3 wg0  R "},
		"fit the footer": {[]session.Interface{"kyiv-office-1", "kyiv-office-2", "lviv-office-33"}, 80, " 1 ky…  2 ky…  3 lv… │", " 1 kyiv-office-1  2 kyiv-office-2  3 lviv-office-33  R Перезапуск SOCKS  Q Вихід"},
		"wide terminal":  {[]session.Interface{long0, long1, long2}, 240, " 1 " + long0 + "   2 " + long1 + "   3 " + long2 + " ", " 1 " + long0 + "  2 " + long1 + "  3 " + long2 + "  R "},
	} {
		t.Run(name, func(t *testing.T) {
			// Without an active interface the rest of the screen names none.
			state := workingState()
			state.Active = ""
			usual := newTestScreen(t, state, test.width, 24).lines()
			connected := newInterfaceScreen(t, test.interfaces, state, test.width, 24).lines()
			for frame, lines := range map[string][]string{
				"connected": connected,
				"first":     newUnconnectedScreen(t, test.interfaces, test.width, 24).lines(),
			} {
				if !strings.HasPrefix(lines[2], "│ "+test.pane) {
					t.Errorf("%s frame: pane %q, want %q", frame, lines[2], test.pane)
				}
				last := lines[len(lines)-1]
				if !strings.HasPrefix(last, test.footer) || !strings.Contains(last, "R Перезапуск") || !strings.Contains(last, "Q Вихід") {
					t.Errorf("%s frame: footer %q, want %q", frame, last, test.footer)
				}
			}
			// Nothing but the options themselves differs from the usual screen.
			afterOptions := func(line string) string {
				_, rest, _ := strings.Cut(strings.TrimPrefix(line, "│"), "│")
				return rest
			}
			for i := range usual[:len(usual)-1] {
				got, want := connected[i], usual[i]
				if i == 2 {
					got, want = afterOptions(got), afterOptions(want)
				}
				if got != want {
					t.Errorf("line %d: %q, want %q", i, got, want)
				}
			}
		})
	}

	t.Run("styles of shortened names", func(t *testing.T) {
		state := workingState()
		state.Active, state.VPN, state.Target = long0, session.VPNActivating, long2
		content := newInterfaceScreen(t, []session.Interface{long0, long1, long2}, state, 80, 24).model.View().Content
		for _, want := range []string{"\x1b[7m 1 of… ", "\x1b[2m 2 of… ", "\x1b[33m 3 of… "} {
			if !strings.Contains(content, want) {
				t.Errorf("no %q in %q", want, content)
			}
		}
	})
}

func TestConnectionColumns(t *testing.T) {
	for width, want := range map[int][]int{
		80:  {21, 31, 20}, // The middle one needs its width for IPv4 endpoints.
		100: {31, 31, 30},
		101: {31, 31, 31},
		130: {41, 41, 40},
		200: {64, 64, 64},
	} {
		line := newTestScreen(t, workingState(), width, 24).lines()[2]
		columns := strings.Split(strings.Trim(line, "│"), "│")
		var got []int
		for _, column := range columns {
			got = append(got, len([]rune(column))-1) // Without the space before it.
		}
		got[len(got)-1]-- // Nor the one before the frame.
		if !slices.Equal(got, want) {
			t.Errorf("%d columns: widths %v, want %v", width, got, want)
		}
	}
}

func TestLogNeverShrinksWhenHeightGrows(t *testing.T) {
	prompt := workingState()
	prompt.Prompt = &session.Prompt{ID: 1, Text: "Password:"}
	for name, state := range map[string]session.State{"panes": workingState(), "prompt": prompt} {
		previous := 0
		for height := 24; height <= 60; height++ {
			entries := 0
			for _, line := range newTestScreen(t, state, 80, height).lines() {
				if strings.Contains(line, "подія") {
					entries++
				}
			}
			if entries < previous {
				t.Errorf("%s: %d log entries at height %d, %d one row lower", name, entries, height, previous)
			}
			previous = entries
		}
	}
}

func TestGraphsShareScaleAndShowLastMinute(t *testing.T) {
	state := workingState()
	// 30 of the 60 seconds; TX is half of RX, which reaches the scale.
	state.Traffic.RXRates = slices.Repeat([]float64{2 << 20}, 30)
	state.Traffic.TXRates = slices.Repeat([]float64{1 << 20}, 30)
	s := newTestScreen(t, state, 80, 24)
	s.requireLine("−60 с", "зараз")
	var rows []string
	for _, line := range s.lines() {
		if dots := strings.TrimFunc(line, func(r rune) bool { return r < 0x2800 || r > 0x28ff }); dots != "" {
			rows = append(rows, dots)
		}
	}
	// The history begins within the cell between the halves.
	const cells = 33
	half := func(row, cell string) bool {
		runes := []rune(row)
		return len(runes) == cells && string(runes[:cells/2]) == strings.Repeat("⠀", cells/2) &&
			string(runes[cells/2+1:]) == strings.Repeat(cell, cells/2)
	}
	if len(rows) != 4 || !half(rows[0], "⣿") || !half(rows[1], "⣿") || !half(rows[2], "⠀") || !half(rows[3], "⣿") {
		t.Errorf("graphs:\n%s", strings.Join(rows, "\n"))
	}
}

// TestStyles compares with the escape sequences themselves, which name colours
// of the terminal palette.
func TestStyles(t *testing.T) {
	const green, yellow, red, cyan, dim, reversed = "32", "33", "31", "36", "2", "7"
	type styled struct{ style, text string }
	for name, test := range map[string]struct {
		change func(*session.State)
		want   []styled
	}{
		"working": {func(*session.State) {}, []styled{{green, "● активний"}, {green, "● працює"},
			{reversed, " 1 wg0 "}, {dim, " 2 wg1 "}, {"1", "Link: wg0"}, {"1;" + green, "↓ RX"}, {"1;" + cyan, "↑ TX"}}},
		"other interface": {func(s *session.State) { s.Active = wg1 },
			[]styled{{dim, " 1 wg0 "}, {reversed, " 2 wg1 "}, {"1", "Link: wg1"}}},
		"no active interface": {func(s *session.State) { s.Active = "" },
			[]styled{{dim, " 1 wg0 "}, {dim, " 2 wg1 "}, {"1", "Link: —"}}},
		"activating": {func(s *session.State) {
			s.VPN, s.Tunnel = session.VPNActivating, session.TunnelWaitingVPN
		}, []styled{{yellow, "○ запуск"}, {yellow, "○ чекає WG"}}},
		"confirming": {func(s *session.State) { s.VPN, s.Tunnel = session.VPNConfirming, session.TunnelStopping },
			[]styled{{yellow, "○ перевірка"}, {yellow, "○ зупинка"}}},
		"failed": {func(s *session.State) { s.VPN, s.Tunnel = session.VPNFailed, session.TunnelWaitingVPN },
			[]styled{{red, "● відмова"}, {yellow, "○ чекає WG"}}},
		"tunnel failed": {func(s *session.State) {
			s.Tunnel, s.SOCKSCheck = session.TunnelFailed, session.CheckFailed
		}, []styled{{green, "● активний"}, {red, "● відмова"}, {red, "невдала"}}},
		"tunnel starting": {func(s *session.State) { s.Tunnel = session.TunnelStarting }, []styled{{yellow, "○ запуск"}}},
		"tunnel blocked":  {func(s *session.State) { s.Tunnel = session.TunnelBlocked }, []styled{{yellow, "○ конфлікт"}}},
		"log levels": {func(s *session.State) {
			s.Log = []session.Entry{{Level: session.LevelInfo}, {Level: session.LevelWarn}, {Level: session.LevelError}}
		}, []styled{{green, "INFO"}, {yellow, "WARN"}, {red, "ERROR"}}},
	} {
		t.Run(name, func(t *testing.T) {
			state := workingState()
			test.change(&state)
			content := newTestScreen(t, state, 80, 24).model.View().Content
			for _, want := range test.want {
				if !strings.Contains(content, "\x1b["+want.style+"m"+want.text) {
					t.Errorf("no %q in style %s:\n%q", want.text, want.style, content)
				}
			}
		})
	}
}

func TestStates(t *testing.T) {
	in := func(d time.Duration) time.Time { return testNow.Add(d) }
	for name, test := range map[string]struct {
		change func(*session.State)
		want   [][]string
	}{
		"nothing available": {
			func(s *session.State) { *s = session.State{} },
			[][]string{{"WireGuard", "○ вимкнено"}, {"Сесія", "—"}, {"Endpoint", "—"}, {"Handshake", "—"},
				{"Пінг", "—"}, {"○ чекає WG"}, {"↓ RX —"}, {"Отримано —", "Надіслано —"}, {"DNS Servers", "—"}},
		},
		"VPN failed": {
			func(s *session.State) {
				s.VPN, s.VPNRetryAt, s.Tunnel = session.VPNFailed, in(59500*time.Millisecond), session.TunnelWaitingVPN
			},
			[][]string{{"WireGuard", "● відмова"}, {"Повтор", "через 60 с"}, {"SOCKS", "○ чекає WG"}},
		},
		"manual switch during a countdown": {
			func(s *session.State) {
				s.VPN, s.Target, s.VPNRetryAt = session.VPNActivating, wg1, in(7*time.Second)
			},
			[][]string{{"WireGuard", "○ запуск"}, {"Повтор", "через 7 с"}},
		},
		"manual restart during a countdown": {
			func(s *session.State) {
				s.Tunnel, s.TunnelRetryAt = session.TunnelStarting, in(30*time.Second)
			},
			// The countdown takes the row of the external IP.
			[][]string{{"SOCKS", "○ запуск"}, {"192.0.2.224/32", "Повтор", "через 30 с"},
				{"24 с тому", "*:8888"}, {"Пінг", "Перевірка"}},
		},
		"external IP unknown": {
			func(s *session.State) { s.ExternalIP = netip.Addr{} },
			[][]string{{"SOCKS", "● працює"}, {"24 с тому", "IP", "—"}},
		},
		"both conflicts": {
			func(s *session.State) {
				s.VPNConflicts, s.Requested = []session.Interface{wg1}, wg1
				s.SOCKSConflict, s.Tunnel = true, session.TunnelBlocked
			},
			[][]string{{"wg1 піднято іншим процесом", "перехід на wg1 чекає"},
				{"Порт 8888 зайнятий іншим процесом"}, {"SOCKS", "○ конфлікт"}},
		},
		"three long conflicts": {
			func(s *session.State) {
				s.VPNConflicts = []session.Interface{"office-kyiv-001", "office-kyiv-002", "office-lviv-001"}
			},
			[][]string{{"office-kyiv-001, office-kyiv-002 і office-lviv-001 піднято іншим процесом"}},
		},
		"closing": {
			func(s *session.State) { s.Closing, s.Tunnel = true, session.TunnelStarting },
			[][]string{{"SOCKS", "○ зупинено"}, {"Завершення роботи"}},
		},
		"long message": {
			func(s *session.State) {
				s.Log = append(s.Log, session.Entry{Time: testNow, Source: session.SourceWG,
					Level: session.LevelError, Message: strings.Repeat("слово ", 9) + "кінець першого рядка " +
						strings.Repeat("x", 500)})
			},
			[][]string{{"ERROR", "слово"}, {"рядка"}, {"x…"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := workingState()
			test.change(&state)
			s := newTestScreen(t, state, 80, 24)
			for _, parts := range test.want {
				s.requireLine(parts...)
			}
			for _, size := range [][2]int{{200, 70}, {79, 24}, {40, 8}, {5, 1}} {
				s.model.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
				s.lines()
			}
		})
	}
}

func TestCountdownFollowsTime(t *testing.T) {
	state := workingState()
	state.VPN, state.VPNRetryAt = session.VPNFailed, testNow.Add(5*time.Second)
	s := newTestScreen(t, state, 80, 24)
	for elapsed, want := range map[time.Duration]string{
		0: "через 5 с", time.Second: "через 4 с", 4900 * time.Millisecond: "через 1 с", 6 * time.Second: "через 0 с",
	} {
		s.model.Update(tick(testNow.Add(elapsed)))
		s.requireLine("Повтор", want)
	}
}

func TestExternalTextCannotControlTerminal(t *testing.T) {
	const hostile = "a\x1b[2Jb\x1b]0;title\x07c\u009b31md\x1bce\r\bf\u202eg\x1b]52;c;xx"
	state := workingState()
	state.Log = []session.Entry{{Time: testNow, Source: session.SourceSOCKS, Level: session.LevelInfo, Message: hostile}}
	state.DNS.Domains = []string{hostile}
	s := newTestScreen(t, state, 80, 24)
	s.requireLine("INFO", "abcdefg")
	s.requireLine("DNS Domain abcdefg")

	state.Prompt = &session.Prompt{ID: 1, Text: "first\n" + hostile}
	s.show(state)
	s.requireLine("│ first")
	s.requireLine("│ abcdefg")
	for _, line := range s.lines() {
		if strings.ContainsFunc(line, func(r rune) bool { return r < ' ' || r >= 0x7f && r < 0xa0 || r == 0x202e }) {
			t.Errorf("control character in %q", line)
		}
	}
}

func key(text string) tea.KeyPressMsg {
	return tea.KeyPressMsg{Text: text, Code: []rune(strings.ToLower(text))[0]}
}

func TestKeys(t *testing.T) {
	enter := tea.KeyPressMsg{Code: tea.KeyEnter}
	escape := tea.KeyPressMsg{Code: tea.KeyEscape}
	backspace := tea.KeyPressMsg{Code: tea.KeyBackspace}
	interrupt := tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	question := &session.Prompt{ID: 3, Text: "Enter passphrase:"}
	notice := &session.Prompt{ID: 4, Text: "Confirm user presence", Notice: true}
	const none ExitRequest = -1

	two, three := []session.Interface{wg0, wg1}, []session.Interface{"a", "b", "c"}
	for name, test := range map[string]struct {
		interfaces []session.Interface
		prompt     *session.Prompt
		keys       []tea.Msg
		want       []string
		exit       ExitRequest
	}{
		"commands": {two, nil, []tea.Msg{key("1"), key("2"), key("0"), key("3"), key("r"), key("R"), enter, escape, key("x")},
			[]string{"switch wg0", "switch wg1", "restart", "restart"}, none},
		"three interfaces": {three, nil, []tea.Msg{key("3"), key("1"), key("2"), key("4")},
			[]string{"switch c", "switch a", "switch b"}, none},
		"Ukrainian layout": {two, nil, []tea.Msg{key("к"), key("Й")}, []string{"restart"}, ExitQuit},
		"quit ends input":  {two, nil, []tea.Msg{key("Q"), key("1"), interrupt}, nil, ExitQuit},
		"interrupt":        {two, nil, []tea.Msg{interrupt}, nil, ExitInterrupt},
		"answer": {two, question, []tea.Msg{key("1"), key("2"), key("R"), key("q"), key("Q"), backspace, key(" "),
			tea.PasteMsg{Content: "й\n"}, enter}, []string{`answer 3 "12Rq й"`}, none},
		"cancel":                   {two, question, []tea.Msg{key("1"), escape}, []string{"cancel 3"}, none},
		"interrupt with a prompt":  {two, question, []tea.Msg{key("q"), interrupt}, nil, ExitInterrupt},
		"notice takes only Escape": {two, notice, []tea.Msg{key("1"), key("q"), enter, escape}, []string{"cancel 4"}, none},
	} {
		t.Run(name, func(t *testing.T) {
			state := workingState()
			state.Prompt = test.prompt
			s := newInterfaceScreen(t, test.interfaces, state, 80, 24)
			for _, msg := range test.keys {
				s.model.Update(msg)
			}
			if !slices.Equal(s.connection.requests, test.want) {
				t.Errorf("requests %q, want %q", s.connection.requests, test.want)
			}
			exit := none
			select {
			case exit = <-s.exits:
				s.requireLine("Завершення роботи")
			default:
			}
			if exit != test.exit {
				t.Errorf("exit request %d, want %d", exit, test.exit)
			}
		})
	}
}

func TestPromptAnswer(t *testing.T) {
	state := workingState()
	state.Prompt = &session.Prompt{ID: 1, Text: strings.Repeat("The host is unknown.\n", 30) + "Continue (yes/no)? "}
	s := newTestScreen(t, state, 80, 24)
	for _, letter := range []string{"s", "3", "z"} {
		s.model.Update(key(letter))
	}
	s.requireLine("Continue (yes/no)?")
	s.requireLine("Відповідь: ••• ")
	s.requireLine("Enter Відповісти", "Esc Скасувати", "Ctrl+C Вихід")

	// What was typed for one prompt is not part of the answer to the next.
	state.Prompt = &session.Prompt{ID: 2, Text: "Password:"}
	s.show(state)
	s.model.Update(key("p"))
	s.model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if want := []string{`answer 2 "p"`}; !slices.Equal(s.connection.requests, want) {
		t.Errorf("requests %q, want %q", s.connection.requests, want)
	}

	// The rest of an answer to a prompt that has closed is not a command.
	s.connection.requests = nil
	s.model.Update(key("x"))
	state.Prompt = nil
	s.show(state)
	s.model.Update(key("1"))
	s.model.Update(tick(testNow.Add(2 * time.Second)))
	s.model.Update(key("2"))
	if want := []string{"switch wg1"}; !slices.Equal(s.connection.requests, want) {
		t.Errorf("requests after the prompt %q, want %q", s.connection.requests, want)
	}
}
