package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// externalIPURL answers with the address the request came from, as text.
	externalIPURL     = "https://checkip.amazonaws.com"
	externalIPTimeout = 10 * time.Second
	maxAddressText    = 64
)

// ExternalIP asks a public service, through the proxy of p, for the address
// that other hosts see behind the proxy. It takes at most 10 seconds.
func (t *Tunnel) ExternalIP(ctx context.Context, p *Process) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, externalIPTimeout)
	defer cancel()
	if err := t.requireOwnListener(p); err != nil {
		return netip.Addr{}, err
	}
	// With "socks5h" the name is resolved behind the proxy.
	proxy := &url.URL{Scheme: "socks5h", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(t.port))}
	client := http.Client{
		// Each request needs a new connection, because ssh can be restarted.
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, externalIPURL, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return netip.Addr{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("%s: %s", externalIPURL, response.Status)
	}
	text, err := io.ReadAll(io.LimitReader(response.Body, maxAddressText))
	if err != nil {
		return netip.Addr{}, err
	}
	address, err := netip.ParseAddr(strings.TrimSpace(string(text)))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s: неочікувана відповідь", externalIPURL)
	}
	return address, nil
}
