# vpn-panel

A terminal UI for personal use that brings up one of your WireGuard interfaces and an SSH SOCKS tunnel through it, watches both and recovers them. The interface is in Ukrainian.

- The interfaces come from the configurations `/etc/wireguard/<name>.conf`: the first three names in alphabetical order, ignoring letter case. The directory is read once, at start. The event log names the configurations beyond the third, which are not used.
- The VPN starts on the first interface. If it stops working, the program tries the next one, and after the last the first again.
- If only the tunnel fails, just the tunnel is restarted.
- Once every interface has failed, further attempts wait for a growing delay, which the screen counts down. So do repeated restarts of the tunnel.
- One of these interfaces or port 8888 held by another process is reported and never touched.
- While the tunnel works, the screen shows the external IP address behind the proxy. The program asks `checkip.amazonaws.com` for it through the tunnel, after every tunnel start and then every 10 minutes, or a minute after a failed lookup.
- Exiting closes the tunnel and brings the interface down.

**The SOCKS proxy listens on port 8888 on all addresses, without a password: anyone on the local network can use it.**

## Requirements

- Linux, and Go 1.26.4 or later to build
- `sudo`, `wg-quick` and `wg` (wireguard-tools), `ssh` (OpenSSH), `resolvectl` (systemd-resolved) from systemd 259 or later
- At least one WireGuard configuration in `/etc/wireguard`. The program brings up any of the first three by itself, so each of them must:
  - lead to `bastion`
  - set a DNS server, because the VPN check queries it
  - be a regular file or a symbolic link to one
  - have a name that `wg-quick` accepts: up to 15 Latin letters, digits and `_=+.-`. The program skips `.`, `..`, `all`, `default`, `interfaces`, numbers such as `5` or `0x10`, and names that begin with `-`
- An SSH host alias `bastion` that is reachable through the VPN

The alias, the directory and the port are fixed in the program.

## Build and run

```sh
go build
./vpn-panel
```

Run it as your own user, in a terminal of at least 80×24. `sudo` asks for the password before the screen opens; `ssh` prompts are answered on the screen.

## Keys

| Key | Action |
| --- | --- |
| `1`–`3` | Switch to the interface in that position on the screen |
| `R` | Restart the SOCKS tunnel |
| `Q`, Ctrl+C | Exit |

While `ssh` asks a question, keys are typed into the answer: Enter sends it, Esc cancels it and stops the tunnel, Ctrl+C exits.
