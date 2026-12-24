package wireguard

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// maxManaged is how many interfaces the program manages at most.
const maxManaged = 3

var (
	// acceptedName is what wg-quick accepts as an interface name.
	acceptedName = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)
	// ambiguousName matches accepted names that wg, wg-quick, ip, resolvectl or
	// the kernel can take for something else than one interface. resolvectl reads
	// numbers in every notation as interface indexes.
	ambiguousName = regexp.MustCompile(`^(\.|\.\.|all|default|interfaces|-.*|` +
		`\+?([0-9]+|0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+))$`)
)

// readConfigurations returns the interfaces configured in the directory in
// alphabetical order: those to manage and those beyond the limit. At least one
// is managed if err is nil. It never opens a configuration, which holds keys.
func readConfigurations(directory string) (managed, unused []Interface, err error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, nil, fmt.Errorf("не вдалося прочитати список конфігурацій WireGuard: %w", err)
	}
	var names []Interface
	for _, entry := range entries {
		name, isConfiguration := strings.CutSuffix(entry.Name(), ".conf")
		if !isConfiguration || !acceptedName.MatchString(name) || ambiguousName.MatchString(name) {
			continue
		}
		// Stat follows symbolic links; a dangling one is no configuration.
		info, err := os.Stat(filepath.Join(directory, entry.Name()))
		if err == nil && info.Mode().IsRegular() {
			names = append(names, Interface(name))
		}
	}
	if len(names) == 0 {
		return nil, nil, fmt.Errorf("у %s немає жодної придатної конфігурації WireGuard", directory)
	}
	slices.SortFunc(names, func(a, b Interface) int {
		return cmp.Or(
			strings.Compare(strings.ToLower(string(a)), strings.ToLower(string(b))),
			strings.Compare(string(a), string(b)))
	})
	limit := min(len(names), maxManaged)
	return names[:limit], names[limit:], nil
}
