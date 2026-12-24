package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// graphSeconds is the time span of a graph; the session keeps one rate per second.
const graphSeconds = 60

// minScale keeps a graph flat while there is next to no traffic.
const minScale = 10 << 10

// graph draws the rates as filled Braille columns, the latest at the right edge.
func graph(rates []float64, scale float64, width, rows int) []string {
	const perCellX, perCellY = 2, 4
	// bits holds the Braille dot of each position within a cell.
	bits := [perCellY][perCellX]rune{{0x01, 0x08}, {0x02, 0x10}, {0x04, 0x20}, {0x40, 0x80}}
	cells := make([][]rune, rows)
	for y := range cells {
		cells[y] = slices.Repeat([]rune{0x2800}, width)
	}

	history := make([]float64, graphSeconds)
	rates = rates[max(len(rates)-graphSeconds, 0):]
	copy(history[graphSeconds-len(rates):], rates)
	columns, height := width*perCellX, rows*perCellY
	for x := range columns {
		position := float64(x) * (graphSeconds - 1) / float64(columns-1)
		before := int(position)
		after := min(before+1, graphSeconds-1)
		rate := history[before] + (history[after]-history[before])*(position-float64(before))
		if rate <= 0 {
			continue
		}
		dots := min(max(int(rate/scale*float64(height)+0.5), 1), height)
		for y := height - dots; y < height; y++ {
			cells[y/perCellY][x/perCellX] |= bits[y%perCellY][x%perCellX]
		}
	}

	lines := make([]string, rows)
	for y := range cells {
		lines[y] = string(cells[y])
	}
	return lines
}

// graphScale is the smallest round value that no rate exceeds. Both graphs
// share it.
func graphScale(rates ...[]float64) float64 {
	highest := float64(minScale)
	for _, series := range rates {
		for _, rate := range series {
			highest = max(highest, rate)
		}
	}
	for unit := float64(1 << 10); ; unit *= 1 << 10 {
		for _, step := range []float64{1, 2, 5, 10, 20, 50, 100, 200, 500} {
			if step*unit >= highest {
				return step * unit
			}
		}
	}
}

func formatBytes(bytes float64) string {
	units := []string{"Б", "КіБ", "МіБ", "ГіБ", "ТіБ"}
	unit := 0
	for bytes >= 1<<10 && unit < len(units)-1 {
		bytes /= 1 << 10
		unit++
	}
	digits := 0
	switch {
	case unit == 0:
	case bytes < 10:
		digits = 2
	case bytes < 100:
		digits = 1
	}
	number := fmt.Sprintf("%.*f", digits, bytes)
	return number + " " + units[unit]
}

// formatScale omits the decimals, because scales are round.
func formatScale(scale float64) string {
	number, unit, _ := strings.Cut(formatBytes(scale), " ")
	if strings.Contains(number, ".") {
		number = strings.TrimRight(strings.TrimRight(number, "0"), ".")
	}
	return number + " " + unit + "/с"
}

func formatClock(d time.Duration) string {
	seconds := int(max(d, 0).Seconds())
	return fmt.Sprintf("%02d:%02d:%02d", seconds/3600, seconds/60%60, seconds%60)
}

func formatAgo(d time.Duration) string {
	d = max(d, 0)
	switch {
	case d < 2*time.Minute:
		return fmt.Sprintf("%d с тому", int(d.Seconds()))
	case d < 2*time.Hour:
		return fmt.Sprintf("%d хв тому", int(d.Minutes()))
	}
	return fmt.Sprintf("%d год тому", int(d.Hours()))
}

func formatPing(d time.Duration) string {
	if d < time.Millisecond {
		return "<1 мс"
	}
	return fmt.Sprintf("%d мс", d.Round(time.Millisecond).Milliseconds())
}
