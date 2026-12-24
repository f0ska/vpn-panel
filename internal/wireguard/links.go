// Package wireguard brings the configured WireGuard interfaces up and down
// through a privileged helper process, and reports facts about the active one.
//
// Error texts are user-facing and therefore Ukrainian.
package wireguard

import (
	"fmt"
	"net"
)

// Interface is the name of a network interface.
type Interface string

// Link identifies one kernel link. A link that another process recreates under
// the same name has a different index.
type Link struct {
	Name  Interface `json:"name"`
	Index int       `json:"index"`
}

// linkLookup returns the interface indexes of all existing links.
type linkLookup func() (map[Interface]int, error)

func kernelLinks() (map[Interface]int, error) {
	all, err := net.Interfaces()
	for range 2 {
		// The kernel can interrupt the listing when links change meanwhile.
		if err == nil {
			break
		}
		all, err = net.Interfaces()
	}
	if err != nil {
		return nil, fmt.Errorf("не вдалося прочитати список інтерфейсів: %w", err)
	}
	links := map[Interface]int{}
	for _, link := range all {
		links[Interface(link.Name)] = link.Index
	}
	return links, nil
}

func owns(links map[Interface]int, own *Link) bool {
	return own != nil && links[own.Name] == own.Index
}

// foreignLinks returns the managed interfaces whose existing link is not own.
func foreignLinks(links map[Interface]int, managed []Interface, own *Link) []Interface {
	var foreign []Interface
	for _, name := range managed {
		index, exists := links[name]
		if exists && (own == nil || *own != Link{name, index}) {
			foreign = append(foreign, name)
		}
	}
	return foreign
}
