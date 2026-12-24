package wireguard

import (
	"fmt"
	"regexp"
	"strings"
)

// knownOutput lists the only wg-quick, wg and ip failure messages that may
// leave the helper. "…" stands for a quoted value. The listed text is reported
// instead of the matched line, so no part of the real output can leak a key.
var knownOutput = compileKnownOutput(
	"wg-quick: `…' does not exist",
	"wg-quick: `…' already exists",
	"wg-quick: `…' is not a WireGuard interface",
	"wg-quick: `…' is neither true nor false",
	"wg-quick: The config file must be a valid interface name, followed by .conf",
	"wg-quick: Could not write configuration file",
	"wg-quick: Could not move configuration file",
	"[!] Missing WireGuard kernel module. Falling back to slow userspace implementation.",

	"Line unrecognized: `…'",
	"Configuration parsing error",
	"Invalid configuration",
	"Key is not the correct length or format: `…'",
	"Unable to parse empty endpoint",
	"Unable to parse empty port",
	"Unable to find matching brace of endpoint: `…'",
	"Unable to find port of endpoint: `…'",
	"Neither IPv4 nor IPv6 address found: `…'",
	"Unable to parse IP address: `…'",
	"AllowedIP is not in the correct format: `…'",
	"Fwmark is neither 0/off nor 0-0xffffffff: `…'",
	"Persistent keepalive interval is neither 0/off nor 1-65535: `…'",
	"Name or service not known: `…'",
	"Temporary failure in name resolution: `…'",
	"No address associated with hostname: `…'",
	"Unable to modify interface: Invalid argument",
	"Unable to modify interface: No such device",
	"Unable to modify interface: Operation not permitted",
	"Unable to modify interface: Address already in use",
	"Unable to access interface: No such device",
	"Unable to access interface: Operation not permitted",

	"RTNETLINK answers: File exists",
	"RTNETLINK answers: Invalid argument",
	"RTNETLINK answers: Network is unreachable",
	"RTNETLINK answers: No such device",
	"RTNETLINK answers: No such process",
	"RTNETLINK answers: Operation not permitted",
	"RTNETLINK answers: Operation not supported",
	"RTNETLINK answers: Permission denied",
	"Error: Unknown device type.",
	"Cannot find device \"…\"",
)

type knownLine struct {
	pattern *regexp.Regexp
	text    string
}

func compileKnownOutput(texts ...string) []knownLine {
	lines := make([]knownLine, len(texts))
	for i, text := range texts {
		pattern := strings.ReplaceAll(regexp.QuoteMeta(text), "…", ".*")
		lines[i] = knownLine{regexp.MustCompile("^" + pattern + "$"), text}
	}
	return lines
}

// describeFailure turns the output of a failed wg-quick run into text that is
// safe to leave the helper.
func describeFailure(action string, name Interface, output string) string {
	var parts []string
	seen := map[string]bool{}
	withheld := false
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		text, known := recognise(line)
		if !known {
			withheld = true
		} else if !seen[text] {
			seen[text] = true
			parts = append(parts, text)
		}
	}
	if withheld {
		parts = append(parts, fmt.Sprintf(
			"решту виводу приховано, його покаже «sudo wg-quick %s %s» у терміналі", action, name))
	}
	return strings.Join(parts, "; ")
}

func recognise(line string) (string, bool) {
	for _, known := range knownOutput {
		if known.pattern.MatchString(line) {
			return known.text, true
		}
	}
	return "", false
}

// tracedLink reports whether the output of a failed "wg-quick up" shows that
// this run created the link, as opposed to finding one of another process, and
// whether it began to delete the link afterwards.
func tracedLink(name Interface, output string) (created, deleted bool) {
	_, after, found := strings.Cut("\n"+output,
		fmt.Sprintf("\n[#] ip link add dev %s type wireguard\n", name))
	// ip prints nothing on success, so the next line is a command of wg-quick.
	created = found && (after == "" || strings.HasPrefix(after, "[#] "))
	return created, strings.Contains(after, fmt.Sprintf("[#] ip link delete dev %s", name))
}
