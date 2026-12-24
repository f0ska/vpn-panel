package tunnel

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// portListeners tells who listens on a TCP port.
type portListeners struct {
	own     bool
	foreign bool
}

// findListeners attributes the IPv4 and IPv6 listeners on port to the process
// pid; pid 0 owns none.
func findListeners(port, pid int) (portListeners, error) {
	inodes, err := listeningInodes(port)
	if err != nil {
		return portListeners{}, err
	}
	var result portListeners
	if len(inodes) == 0 {
		return result, nil
	}
	owned := map[string]bool{}
	if pid != 0 {
		if owned, err = socketInodes(pid); err != nil {
			return portListeners{}, err
		}
	}
	var foreign []string
	for inode := range inodes {
		if owned[inode] {
			result.own = true
		} else {
			foreign = append(foreign, inode)
		}
	}
	if len(foreign) == 0 {
		return result, nil
	}
	// A listener closed between the two reads above also looks foreign.
	if inodes, err = listeningInodes(port); err != nil {
		return portListeners{}, err
	}
	for _, inode := range foreign {
		result.foreign = result.foreign || inodes[inode]
	}
	return result, nil
}

func listeningInodes(port int) (map[string]bool, error) {
	inodes := map[string]bool{}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		file, err := os.Open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue // IPv6 is disabled.
		}
		if err != nil {
			return nil, err
		}
		scanner := bufio.NewScanner(file)
		suffix := fmt.Sprintf(":%04X", port)
		for scanner.Scan() {
			// sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
			fields := strings.Fields(scanner.Text())
			const listen = "0A"
			if len(fields) > 9 && fields[3] == listen && strings.HasSuffix(fields[1], suffix) {
				inodes[fields[9]] = true
			}
		}
		file.Close()
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	return inodes, nil
}

func socketInodes(pid int) (map[string]bool, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	inodes := map[string]bool{}
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue // The descriptor was closed meanwhile.
		}
		if inode, ok := strings.CutPrefix(target, "socket:["); ok {
			inodes[strings.TrimSuffix(inode, "]")] = true
		}
	}
	return inodes, nil
}
