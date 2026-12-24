package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"vpn-panel/internal/session"
)

const (
	minWidth, minHeight = 80, 24
	// Above compactHeight the middle panes get up to extraPaneRows more rows for
	// dividers and taller graphs. They grow with the terminal row by row, so that
	// the log never loses rows to them.
	compactHeight = 31
	extraPaneRows = 3

	connectionRows = 4
	dnsWidth       = 32
	// maxEntryRows bounds how much of the log one long message can take.
	maxEntryRows = 3

	unavailable = "—"
)

func (m *model) View() tea.View {
	view := tea.NewView(strings.Join(m.lines(), "\n"))
	view.AltScreen = true
	return view
}

// lines returns exactly height lines of width cells.
func (m *model) lines() []string {
	if m.width <= 0 || m.height <= 0 {
		return nil
	}
	if m.width < minWidth || m.height < minHeight {
		return m.smallScreen()
	}
	lines := []string{m.topLine()}
	lines = append(lines, m.conflictLines()...)
	lines = append(lines, frame("Підключення", m.width, m.connectionLines(m.width-frameWidth))...)

	const footer = 1
	minLog := frameHeight + 1
	free := m.height - len(lines) - footer
	if m.state.Prompt != nil {
		lines = append(lines, m.promptPane(free-minLog)...)
	} else {
		lines = append(lines, m.middlePanes()...)
	}
	logRows := m.height - len(lines) - footer - frameHeight
	lines = append(lines, frame("Логи", m.width, m.logLines(m.width-frameWidth, logRows))...)
	return append(lines, m.footer())
}

// smallScreen keeps the state and an open prompt usable in a small terminal.
func (m *model) smallScreen() []string {
	wg, socks := m.vpnState(), m.tunnelState()
	lines := []string{
		row(m.width, append([]span{{"WireGuard ", dim}, wg}, m.countdown(" ", m.state.VPNRetryAt)...)...),
		row(m.width, append([]span{{"SOCKS ", dim}, socks}, m.countdown(" ", m.state.TunnelRetryAt)...)...),
	}
	lines = append(lines, m.conflictLines()...)
	switch {
	case m.closing():
		lines = append(lines, m.footer())
	case m.state.Prompt != nil:
		text := wrap(m.state.Prompt.Text, m.width)
		if room := max(m.height-1, 1); len(text) > room {
			text = text[len(text)-room:]
		}
		lines = nil
		for _, line := range text {
			lines = append(lines, row(m.width, span{line, plain}))
		}
		lines = append(lines, m.answerLine(m.width))
	default:
		lines = append(lines, row(m.width,
			span{fmt.Sprintf("Замалий термінал, потрібно %d×%d", minWidth, minHeight), yellow}))
	}
	for len(lines) < m.height {
		lines = append(lines, row(m.width))
	}
	return lines[len(lines)-m.height:]
}

func (m *model) topLine() string {
	return " " + spread(m.width-2, []span{{"vpn", bold}},
		[]span{{"автоматичне відновлення ", dim}, {"● увімкнено", green}}) + " "
}

func (m *model) conflictLines() []string {
	var lines []string
	if names := m.state.VPNConflicts; len(names) > 0 {
		text := fmt.Sprintf(" ▲ Інтерфейс %s піднято іншим процесом", names[0])
		if last := len(names) - 1; last > 0 {
			text = fmt.Sprintf(" ▲ %s і %s піднято іншим процесом",
				strings.Join(interfaceTexts(names[:last]), ", "), names[last])
		}
		if m.state.Requested != "" {
			text += fmt.Sprintf(", перехід на %s чекає", m.state.Requested)
		}
		lines = append(lines, row(m.width, span{text, yellow}))
	}
	if m.state.SOCKSConflict {
		lines = append(lines, row(m.width,
			span{fmt.Sprintf(" ▲ Порт %d зайнятий іншим процесом", m.socksPort), yellow}))
	}
	return lines
}

// field is a labelled value of a pane.
type field struct {
	label string
	value span
}

func fields(width, labelWidth int, list ...field) []string {
	lines := make([]string, len(list))
	for i, f := range list {
		if f.value.text == "" {
			f.value = span{unavailable, dim}
		}
		lines[i] = row(labelWidth, span{f.label, dim}) + row(width-labelWidth, f.value)
	}
	return lines
}

func (m *model) connectionLines(width int) []string {
	const (
		labelWidth = 10
		gaps       = 4
		// minPeer fits every IPv4 endpoint. The rest of minWidth fits every state
		// in the other columns.
		minPeer = 31
	)
	// The columns are equal unless that is too narrow for the middle one. Spare
	// cells go to the first two, because the frame adds one to the last.
	peer := max((width-gaps+1)/3, minPeer)
	vpn := (width - gaps - peer + 1) / 2
	socks := width - gaps - peer - vpn

	state := &m.state
	vpnFields := []field{{"WireGuard", m.vpnState()}}
	if left := m.countdown("через ", state.VPNRetryAt); left != nil {
		vpnFields = append(vpnFields, field{"Повтор", left[0]})
	}
	uptime := span{}
	if !state.SessionStart.IsZero() {
		uptime = span{formatClock(m.now.Sub(state.SessionStart)), plain}
	}
	vpnFields = append(vpnFields, field{"Сесія", uptime})

	handshake, ping := span{}, span{}
	if !state.LatestHandshake.IsZero() {
		handshake = span{formatAgo(m.now.Sub(state.LatestHandshake)), plain}
	}
	if state.Ping > 0 {
		ping = span{formatPing(state.Ping), green}
	}

	socksFields := []field{{"SOCKS", m.tunnelState()}}
	if left := m.countdown("через ", state.TunnelRetryAt); left != nil {
		socksFields = append(socksFields, field{"Повтор", left[0]})
	}
	socksFields = append(socksFields,
		field{"Адреса", span{fmt.Sprintf("*:%d", m.socksPort), plain}})
	socksLines := fields(socks, labelWidth, socksFields...)
	// While the tunnel works, no countdown takes this row.
	if state.Tunnel == session.TunnelWorking {
		ip := span{}
		if state.ExternalIP.IsValid() {
			ip = span{state.ExternalIP.String(), plain}
		}
		// A long address starts further to the left than the other values.
		ipLabelWidth := max(min(labelWidth, socks-lipgloss.Width(ip.text)), len("IP "))
		socksLines = append(socksLines, fields(socks, ipLabelWidth, field{"IP", ip})...)
	}
	socksLines = append(socksLines, fields(socks, labelWidth, field{"Перевірка", m.socksCheck()})...)

	return beside(dim.Render("│")+" ",
		pad(vpn, connectionRows, append([]string{row(vpn, m.interfaceOptions(vpn)...)}, fields(vpn, labelWidth, vpnFields...)...)),
		fields(peer, labelWidth,
			field{"Endpoint", span{state.Endpoint, plain}},
			field{"Адреса", span{strings.Join(state.Addresses, ", "), plain}},
			field{"Handshake", handshake},
			field{"Пінг", ping}),
		pad(socks, connectionRows, socksLines))
}

func pad(width, rows int, lines []string) []string {
	for len(lines) < rows {
		lines = append(lines, row(width))
	}
	return lines
}

// interfaceTexts returns the names as text.
func interfaceTexts(names []session.Interface) []string {
	texts := make([]string, len(names))
	for i, name := range names {
		texts[i] = string(name)
	}
	return texts
}

// interfaceOptions fits all interfaces into width cells. The gaps between them
// give way before the names are shortened.
func (m *model) interfaceOptions(width int) []span {
	const decoration = len(" 1  ")
	names := interfaceTexts(m.interfaces)
	left := width - len(names)*decoration
	fitting := shorten(left, names)
	gap := left-lipgloss.Width(strings.Join(names, "")) >= len(names)-1

	var options []span
	for i, name := range m.interfaces {
		if i > 0 && gap {
			options = append(options, span{" ", plain})
		}
		option := span{" " + interfaceKey(i) + " " + fitting[i] + " ", dim}
		switch name {
		case m.state.Active:
			option.style = reversed
		case m.state.Target, m.state.Requested:
			option.style = yellow
		}
		options = append(options, option)
	}
	return options
}

// countdown is nil unless a countdown runs.
func (m *model) countdown(prefix string, at time.Time) []span {
	if at.IsZero() {
		return nil
	}
	left := max(at.Sub(m.now), 0)
	return []span{{fmt.Sprintf("%s%d с", prefix, (left+time.Second-1)/time.Second), yellow}}
}

func (m *model) vpnState() span {
	switch m.state.VPN {
	case session.VPNActivating:
		return span{"○ запуск", yellow}
	case session.VPNConfirming:
		return span{"○ перевірка", yellow}
	case session.VPNWorking:
		return span{"● активний", green}
	case session.VPNFailed:
		return span{"● відмова", red}
	}
	return span{"○ вимкнено", dim}
}

func (m *model) tunnelState() span {
	switch m.state.Tunnel {
	case session.TunnelStarting:
		if m.state.Closing {
			return span{"○ зупинено", dim} // Nothing starts any more.
		}
		return span{"○ запуск", yellow}
	case session.TunnelWorking:
		return span{"● працює", green}
	case session.TunnelStopping:
		return span{"○ зупинка", yellow}
	case session.TunnelFailed:
		return span{"● відмова", red}
	case session.TunnelBlocked:
		return span{"○ конфлікт", yellow}
	case session.TunnelCancelled:
		return span{"○ зупинено", yellow}
	}
	return span{"○ чекає WG", yellow}
}

func (m *model) socksCheck() span {
	switch m.state.SOCKSCheck {
	case session.CheckPassed:
		return span{"успішна", plain}
	case session.CheckFailed:
		return span{"невдала", red}
	}
	if m.state.Tunnel == session.TunnelStarting && !m.state.Closing {
		return span{"очікування", plain}
	}
	return span{}
}

// extraRows is how many rows the middle panes have beyond the compact layout.
func (m *model) extraRows() int { return min(max(m.height-compactHeight, 0), extraPaneRows) }

func (m *model) middlePanes() []string {
	trafficWidth := m.width - dnsWidth - 1
	return beside(" ",
		frame("Трафік · сесія", trafficWidth, m.trafficLines(trafficWidth-frameWidth)),
		frame("resolvectl", dnsWidth, m.dnsLines(dnsWidth-frameWidth)))
}

func (m *model) trafficLines(width int) []string {
	const axisWidth = 10
	traffic := &m.state.Traffic
	extra := m.extraRows()
	rows := 2
	if extra == 3 {
		rows = 3 // In both graphs, instead of the blank row.
	}
	scale := graphScale(traffic.RXRates, traffic.TXRates)

	var lines []string
	series := func(name string, rates []float64, style lipgloss.Style) {
		rate := unavailable
		if traffic.Known && len(rates) > 0 {
			rate = formatBytes(rates[len(rates)-1]) + "/с"
		}
		lines = append(lines, row(width, span{name + " " + rate, style.Bold(true)}))
		for i, dots := range graph(rates, scale, width-axisWidth, rows) {
			label := ""
			switch i {
			case 0:
				label = formatScale(scale)
			case rows - 1:
				label = "0"
			}
			lines = append(lines, dim.Render(fmt.Sprintf("%*s ", axisWidth-1, label))+style.Render(dots))
		}
	}
	series("↓ RX", traffic.RXRates, green)
	if extra == 2 {
		lines = append(lines, row(width))
	}
	series("↑ TX", traffic.TXRates, cyan)
	lines = append(lines, row(axisWidth)+spread(width-axisWidth,
		[]span{{fmt.Sprintf("−%d с", graphSeconds), dim}}, []span{{"зараз", dim}}))
	if extra >= 1 {
		lines = append(lines, divider(width))
	}
	received, sent := unavailable, unavailable
	if traffic.Known {
		received, sent = formatBytes(float64(traffic.RXTotal)), formatBytes(float64(traffic.TXTotal))
	}
	return append(lines, spread(width,
		[]span{{"↓", green}, {" Отримано ", plain}, {received, bold}},
		[]span{{"↑", cyan}, {" Надіслано ", plain}, {sent, bold}}))
}

func divider(width int) string { return dim.Render(strings.Repeat("─", width)) }

func (m *model) dnsLines(width int) []string {
	link := unavailable
	if m.state.Active != "" {
		link = string(m.state.Active)
	}
	status := span{"○ DNS", dim}
	dns := session.DNS{}
	defaultRoute := ""
	if m.state.DNS != nil {
		dns = *m.state.DNS
		defaultRoute = "no"
		if dns.DefaultRoute {
			defaultRoute = "yes"
		}
		if len(dns.Servers) > 0 {
			status = span{"● DNS", green}
		}
	}

	lines := []string{spread(width, []span{{"Link: " + link, bold}}, []span{status})}
	extra := m.extraRows()
	if extra >= 1 {
		lines = append(lines, divider(width))
	}
	lines = append(lines, fields(width, 13,
		field{"DNS Servers", span{strings.Join(dns.Servers, ", "), plain}},
		field{"DefaultRoute", span{defaultRoute, plain}},
		field{"Scope", span{strings.Join(dns.Scopes, ", "), plain}},
		field{"DNSOverTLS", span{dns.DNSOverTLS, plain}},
		field{"DNSSEC", span{dns.DNSSEC, plain}})...)
	const label = "DNS Domain"
	indent := 0
	if extra >= 2 {
		lines = append(lines, divider(width))
	}
	if extra >= 3 {
		lines = append(lines, row(width, span{label, dim}))
	} else {
		indent = len(label) + 1
	}
	for i, domain := range domainRows(dns.Domains) {
		heading := ""
		if i == 0 {
			heading = label
		}
		lines = append(lines, row(indent, span{heading, dim})+row(width-indent, span{domain, plain}))
	}
	return lines
}

// domainRows fits the domains into the two rows that the pane has for them.
func domainRows(domains []string) [2]string {
	switch len(domains) {
	case 0:
		return [2]string{unavailable}
	case 1:
		return [2]string{domains[0]}
	}
	return [2]string{domains[0], strings.Join(domains[1:], ", ")}
}

// promptPane replaces the middle panes. It is as tall as they are, or taller if
// the question needs it.
func (m *model) promptPane(maxHeight int) []string {
	width := m.width - frameWidth
	text := wrap(m.state.Prompt.Text, width)
	const answerRows = 1
	rows := max(len(text), len(m.dnsLines(dnsWidth-frameWidth))-answerRows)
	rows = min(rows, maxHeight-frameHeight-answerRows)
	// The question itself is at the end.
	text = text[max(len(text)-rows, 0):]

	var lines []string
	for _, line := range text {
		lines = append(lines, row(width, span{line, plain}))
	}
	lines = append(lines, m.answerLine(width))
	return frame("Запит ssh", m.width, pad(width, rows+answerRows, lines))
}

func (m *model) answerLine(width int) string {
	if m.state.Prompt.Notice {
		return row(width, span{"ssh чекає на дію, відповідь не потрібна", dim})
	}
	const label = "Відповідь: "
	room := width - lipgloss.Width(label) - 1
	mask := strings.Repeat("•", min(len(m.answer), max(room, 0)))
	return row(width, span{label, bold}, span{mask, plain}, span{" ", reversed})
}

func (m *model) logLines(width, rows int) []string {
	const timeWidth, sourceWidth, levelWidth = 9, 6, 6
	messageWidth := width - timeWidth - sourceWidth - levelWidth
	// Blocks are collected from the latest entry backwards.
	var blocks [][]string
	count := 0
	for i := len(m.state.Log) - 1; i >= 0 && count < rows; i-- {
		entry := m.state.Log[i]
		level := green
		switch entry.Level {
		case session.LevelWarn:
			level = yellow
		case session.LevelError:
			level = red
		}
		message := wrap(entry.Message, messageWidth)
		if len(message) > maxEntryRows {
			// The joined rest is too long for a row, which marks it with "…".
			message[maxEntryRows-1] += " " + strings.Join(message[maxEntryRows:], " ")
			message = message[:maxEntryRows]
		}
		block := []string{row(timeWidth, span{entry.Time.Format(time.TimeOnly), dim}) +
			row(sourceWidth, span{string(entry.Source), cyan}) +
			row(levelWidth, span{string(entry.Level), level}) +
			row(messageWidth, span{message[0], plain})}
		for _, more := range message[1:] {
			block = append(block, row(width-messageWidth)+row(messageWidth, span{more, plain}))
		}
		blocks = append(blocks, block)
		count += len(block)
	}
	lines := make([]string, 0, max(count, rows))
	for range rows - count {
		lines = append(lines, row(width))
	}
	for i := len(blocks) - 1; i >= 0; i-- {
		lines = append(lines, blocks[i]...)
	}
	return lines[len(lines)-rows:]
}

func (m *model) footer() string {
	key := cyan.Bold(true)
	if m.closing() {
		return row(m.width, span{" ○ Завершення роботи: зупиняю тунель і WireGuard…", yellow})
	}
	status := []span{{"● моніторинг ", dim}}
	var keys []span
	if m.state.Prompt == nil {
		keys = []span{{" ", plain}}
		for i, name := range interfaceTexts(m.interfaces) {
			keys = append(keys, span{interfaceKey(i), key}, span{" " + name + "  ", plain})
		}
		// Long names displace the status, which never changes, and part of a
		// label. Three names of the greatest length then fit into minWidth.
		restart := " Перезапуск SOCKS  "
		others := func() []span {
			return []span{{"R", key}, {restart, plain}, {"Q", key}, {" Вихід", plain}}
		}
		free := m.width - spansWidth(keys)
		if spansWidth(others())+spansWidth(status) >= free {
			status = nil
		}
		if spansWidth(others()) > free {
			restart = " Перезапуск  "
		}
		keys = append(keys, others()...)
	} else {
		keys = []span{{" Enter", key}, {" Відповісти  ", plain}, {"Esc", key}, {" Скасувати  ", plain},
			{"Ctrl+C", key}, {" Вихід", plain}}
		if m.state.Prompt.Notice {
			keys = keys[2:]
			keys[0].text = " Esc"
		}
	}
	return spread(m.width, keys, status)
}
