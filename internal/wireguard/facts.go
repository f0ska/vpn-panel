package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Counters are the byte totals of the active link since it was created.
type Counters struct{ RX, TX uint64 }

func (c *Client) Counters() (Counters, error) {
	link, err := c.active()
	if err != nil {
		return Counters{}, err
	}
	rx, rxErr := readCounter(link.Name, "rx_bytes")
	tx, txErr := readCounter(link.Name, "tx_bytes")
	if err := errors.Join(rxErr, txErr); err != nil {
		return Counters{}, err
	}
	// The files are found by name, so the link must still be the same one.
	if current, err := c.active(); err != nil || current != link {
		return Counters{}, errNoActiveLink
	}
	return Counters{RX: rx, TX: tx}, nil
}

func readCounter(name Interface, file string) (uint64, error) {
	data, err := os.ReadFile(filepath.Join("/sys/class/net", string(name), "statistics", file))
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

// Addresses returns the addresses of the active link in CIDR notation.
func (c *Client) Addresses() ([]string, error) {
	link, err := c.active()
	if err != nil {
		return nil, err
	}
	device, err := net.InterfaceByIndex(link.Index)
	if err != nil {
		return nil, err
	}
	addrs, err := device.Addrs()
	if err != nil {
		return nil, err
	}
	texts := make([]string, len(addrs))
	for i, addr := range addrs {
		texts[i] = addr.String()
	}
	return texts, nil
}

// DNS is what resolvectl reports for the active link.
type DNS struct {
	Servers      []string
	DefaultRoute bool
	// Scopes holds upper-case protocol names, such as "DNS".
	Scopes     []string
	DNSOverTLS string
	DNSSEC     string
	// Domains holds search domains; a routing-only domain starts with "~".
	Domains []string

	// server is the one the VPN check asks; it is invalid without servers.
	server netip.AddrPort
}

func (c *Client) DNS(ctx context.Context) (DNS, error) {
	link, err := c.active()
	if err != nil {
		return DNS{}, err
	}
	return linkDNS(ctx, link)
}

type resolvedServer struct {
	AddressString string `json:"addressString"`
	Port          uint16 `json:"port"`
}

type resolvedLink struct {
	Index         int              `json:"ifindex"`
	CurrentServer *resolvedServer  `json:"currentServer"`
	Servers       []resolvedServer `json:"servers"`
	DefaultRoute  bool             `json:"defaultRoute"`
	DNSOverTLS    string           `json:"dnsOverTLS"`
	DNSSEC        string           `json:"dnssec"`
	Scopes        []struct {
		Protocol string `json:"protocol"`
	} `json:"scopes"`
	SearchDomains []struct {
		Name      string `json:"name"`
		RouteOnly bool   `json:"routeOnly"`
	} `json:"searchDomains"`
}

func linkDNS(ctx context.Context, link Link) (DNS, error) {
	cmd := exec.CommandContext(ctx, "resolvectl", "--json=short", "status", string(link.Name))
	cmd.WaitDelay = 500 * time.Millisecond
	output, err := cmd.Output()
	if err != nil {
		return DNS{}, fmt.Errorf("resolvectl: %w", err)
	}
	var links []resolvedLink
	if err := json.Unmarshal(output, &links); err != nil {
		return DNS{}, fmt.Errorf("resolvectl: %w", err)
	}
	for _, resolved := range links {
		if resolved.Index == link.Index {
			return resolved.dns(), nil
		}
	}
	return DNS{}, fmt.Errorf("resolvectl: немає даних про %s", link.Name)
}

func (r resolvedLink) dns() DNS {
	dns := DNS{DefaultRoute: r.DefaultRoute, DNSOverTLS: r.DNSOverTLS, DNSSEC: r.DNSSEC}
	for _, server := range r.Servers {
		dns.Servers = append(dns.Servers, server.AddressString)
	}
	for _, scope := range r.Scopes {
		dns.Scopes = append(dns.Scopes, strings.ToUpper(scope.Protocol))
	}
	for _, domain := range r.SearchDomains {
		name := domain.Name
		if domain.RouteOnly {
			name = "~" + name
		}
		dns.Domains = append(dns.Domains, name)
	}
	checked := r.CurrentServer
	if checked == nil && len(r.Servers) > 0 {
		checked = &r.Servers[0]
	}
	if checked != nil {
		if addr, err := netip.ParseAddr(checked.AddressString); err == nil {
			port := checked.Port
			if port == 0 {
				port = 53
			}
			dns.server = netip.AddrPortFrom(addr, port)
		}
	}
	return dns
}
