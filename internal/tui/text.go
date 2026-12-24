package tui

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"charm.land/lipgloss/v2"
)

var (
	plain    = lipgloss.NewStyle()
	bold     = plain.Bold(true)
	dim      = plain.Faint(true)
	reversed = plain.Reverse(true)
	green    = plain.Foreground(lipgloss.Green)
	cyan     = plain.Foreground(lipgloss.Cyan)
	yellow   = plain.Foreground(lipgloss.Yellow)
	red      = plain.Foreground(lipgloss.Red)
)

// controlSequences matches terminal control sequences: CSI, then strings such
// as OSC up to their terminator, then the short ones.
var controlSequences = regexp.MustCompile(
	`(?s)(?:\x1b\[|\x{9b})[0-?]*[ -/]*[@-~]?` +
		`|(?:\x1b[\]PX^_]|[\x{90}\x{98}\x{9d}-\x{9f}]).*?(?:\x07|\x1b\\|\x{9c}|$)` +
		`|\x1b[ -/]*[0-~]?`)

// clean makes external text safe to display on one line.
func clean(text string) string {
	text = controlSequences.ReplaceAllString(strings.ToValidUTF8(text, "�"), "")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			return -1 // Cf includes the marks that reorder text.
		}
		return r
	}, text)
}

// wrap cleans text and breaks it into lines; line breaks in it are kept.
func wrap(text string, width int) []string {
	var lines []string
	for part := range strings.SplitSeq(strings.TrimRight(text, "\r\n "), "\n") {
		lines = append(lines, strings.Split(lipgloss.Wrap(clean(part), width, ""), "\n")...)
	}
	return lines
}

// span is a piece of a line in one style.
type span struct {
	text  string
	style lipgloss.Style
}

// row renders spans as exactly width cells. All text on the screen passes
// through it, so it is where external text is cleaned.
func row(width int, spans ...span) string {
	var line strings.Builder
	left := width
	for _, s := range spans {
		text := clean(s.text)
		size := lipgloss.Width(text)
		if size > left {
			text = truncate(text, left)
			size = lipgloss.Width(text)
			left = size
		}
		if text != "" {
			line.WriteString(s.style.Render(text))
		}
		left -= size
		if left <= 0 {
			break
		}
	}
	return line.String() + strings.Repeat(" ", max(width-lipgloss.Width(line.String()), 0))
}

func truncate(text string, width int) string {
	if width <= 0 {
		return ""
	}
	end, size := 0, 0
	for i, r := range text {
		size += lipgloss.Width(string(r))
		if size > width-1 {
			break
		}
		end = i + len(string(r))
	}
	return text[:end] + "…"
}

// shorten truncates the longest texts until all of them fit into width cells
// together. Every text keeps at least one cell.
func shorten(width int, texts []string) []string {
	sizes := make([]int, len(texts))
	left := width
	for i, text := range texts {
		sizes[i] = lipgloss.Width(text)
		left -= sizes[i]
	}
	for ; left < 0; left++ {
		longest := 0
		for i, size := range sizes {
			if size >= sizes[longest] {
				longest = i
			}
		}
		if sizes[longest] <= 1 {
			break
		}
		sizes[longest]--
	}
	short := slices.Clone(texts)
	for i, text := range texts {
		if sizes[i] < lipgloss.Width(text) {
			short[i] = truncate(text, sizes[i])
		}
	}
	return short
}

func spansWidth(spans []span) int {
	size := 0
	for _, s := range spans {
		size += lipgloss.Width(clean(s.text))
	}
	return size
}

// spread renders two groups of spans at the ends of a line.
func spread(width int, left, right []span) string {
	size := min(spansWidth(right), width)
	return row(width-size, left...) + row(size, right...)
}

const (
	// frameWidth and frameHeight are what a frame adds to its content.
	frameWidth  = 4
	frameHeight = 2
)

// frame draws a titled border around lines of width-frameWidth cells.
func frame(title string, width int, lines []string) []string {
	rule := strings.Repeat("─", width-lipgloss.Width(title)-5)
	framed := []string{dim.Render("┌─") + " " + bold.Render(title) + " " + dim.Render(rule+"┐")}
	side := dim.Render("│")
	for _, line := range lines {
		framed = append(framed, side+" "+line+" "+side)
	}
	return append(framed, dim.Render("└"+strings.Repeat("─", width-2)+"┘"))
}

// beside joins blocks of equally many lines.
func beside(gap string, blocks ...[]string) []string {
	lines := make([]string, len(blocks[0]))
	for i := range lines {
		parts := make([]string, len(blocks))
		for j, block := range blocks {
			parts[j] = block[i]
		}
		lines[i] = strings.Join(parts, gap)
	}
	return lines
}
