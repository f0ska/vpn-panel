# vpn-panel

A terminal UI for personal use that brings up a WireGuard interface and an SSH SOCKS tunnel through it, watches both and recovers them. The interface is in Ukrainian.

- The VPN starts on `wg0`. If it stops working, the program switches between `wg0` and `wg1`.
- If only the tunnel fails, just the tunnel is restarted.
- Repeated attempts wait for a growing delay, which the screen counts down.
- An interface or port 8888 held by another process is reported and never touched.
- While the tunnel works, the screen shows the external IP address behind the proxy. The program asks `checkip.amazonaws.com` for it through the tunnel, after every tunnel start and then every 10 minutes, or a minute after a failed lookup.
- Exiting closes the tunnel and brings the interface down.

**The SOCKS proxy listens on port 8888 on all addresses, without a password: anyone on the local network can use it.**

## Requirements

- Linux, and Go 1.26.4 or later to build
- `sudo`, `wg-quick` and `wg` (wireguard-tools), `ssh` (OpenSSH), `resolvectl` (systemd-resolved) from systemd 259 or later
- WireGuard configurations `/etc/wireguard/wg0.conf` and `/etc/wireguard/wg1.conf`; each must set a DNS server, because the VPN check queries it
- An SSH host alias `bastion` that is reachable through the VPN

These names and the port are fixed in the program.

## Build and run

```sh
go build
./vpn-panel
```

Run it as your own user, in a terminal of at least 80×24. `sudo` asks for the password before the screen opens; `ssh` prompts are answered on the screen.

## Keys

| Key | Action |
| --- | --- |
| `1`, `2` | Switch to `wg0` or `wg1` |
| `R` | Restart the SOCKS tunnel |
| `Q`, Ctrl+C | Exit |

While `ssh` asks a question, keys are typed into the answer: Enter sends it, Esc cancels it and stops the tunnel, Ctrl+C exits.
