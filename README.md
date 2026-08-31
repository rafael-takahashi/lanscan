# lanscan

A terminal dashboard for your local network: which devices are on it, what
they probably are, and a live log of everything that joins or leaves — with a
desktop notification for each.

```
lanscan  192.168.18.0/24 on enp6s0                    5 online   7 known
╭─ Devices ──────────────────────────────╮╭─ Events ─────────────╮
│   IP            NAME      VENDOR  …    ││ 19:31:02 · watching …│
│ ● 192.168.18.1  —         Huawei  …    ││ 19:31:04 ▲ joined  … │
│▎● 192.168.18.8  DESKTOP…  Giga-b… …    ││ 19:33:20 ▼ left    … │
│ ● 192.168.18.11 archbox   ASRock  …    ││                      │
│ ○ 192.168.18.12 —         Intel   …    ││                      │
│ ─────────────────────────────────────  ││                      │
│ MAC    3c:7c:3f:…                      ││                      │
│ OS     Microsoft Windows 10            ││                      │
│ Ports  135/msrpc, 139/netbios-ssn, 445 ││                      │
│ Seen   since 19:31:04 · 3s ago         ││                      │
╰────────────────────────────────────────╯╰──────────────────────╯
tab pane · ^↑/^↓ page · / filter · space watch · n notify · q quit
```

## Install

Linux only — device discovery is built on an `AF_PACKET` ARP socket.

### From source

```bash
make install     # builds, installs to ~/.local/bin, grants CAP_NET_RAW
```

### With go install

```bash
go install github.com/rafael-takahashi/lanscan@latest
sudo setcap cap_net_raw+ep "$(command -v lanscan)"
```

### From a release archive

Grab the tarball for your architecture from the [releases
page](https://github.com/rafael-takahashi/lanscan/releases), then:

```bash
tar xzf lanscan_*_linux_amd64.tar.gz
install -Dm755 lanscan ~/.local/bin/lanscan
sudo setcap cap_net_raw+ep ~/.local/bin/lanscan
```

### About CAP_NET_RAW

`lanscan` sends and reads raw Ethernet frames to speak ARP, which the kernel
only allows with `CAP_NET_RAW`. Granting that one capability to the binary
means the tool never has to run as root.

`make install` and `make caps` apply it for you; the other two routes need the
`setcap` line above, once, after installing. **The capability is attached to
the file, so it must be re-applied after every rebuild, reinstall or upgrade**
— including `go install` of a newer version. Without it, startup fails on
opening the ARP socket.

Optional: install `nmap` for the deep fingerprint of new devices, and
`libnotify` for desktop notifications. Both are detected at runtime and the
tool degrades cleanly without them.

## Use

```bash
lanscan                      # auto-detect the subnet from the default route
lanscan 192.168.1.0/24       # or name it
lanscan -headless            # no UI, one line per event on stdout
```

| Key | Action |
| --- | --- |
| `tab` | switch focus between the device list and the event log |
| `↑`/`↓`, `k`/`j` | move within the focused pane |
| `ctrl+↑`/`ctrl+↓`, `ctrl+b`/`ctrl+f` | scroll a screenful of the focused pane |
| `ctrl+u`/`ctrl+d` | scroll half a screenful, keeping context in view |
| `home`/`end`, `g`/`G` | jump to the first or last entry |
| `space` | watch or unwatch the selected device |
| `n` | mute or unmute desktop notifications |
| `/` | filter the focused pane; type to narrow, `enter` to keep it, `esc` to drop it |
| `q`, `esc` | quit (`esc` clears the filter first) |

The filter is a plain case-insensitive substring search over everything the
pane knows, not only what fits on screen: a device matches on IP, MAC,
hostname, vendor, type, OS, link and status, an event on its text, timestamp
and the device behind it. Space-separated words are ANDed, so `apple offline`
means both. Each pane keeps its own query, and its title shows how many of the
rows survived it.

`space` singles a device out for attention, marking it `◆`. Watching scopes two
things: which devices keep being **probed** after they arrive, and which ones
raise a **desktop notification**. It deliberately scopes neither the ARP sweep
nor the event log — every device is still swept, so the online/offline column
stays honest, and every join and leave is still recorded, because the log is
where you would notice a device you ought to have been watching.

Watching nothing watches everything, so the feature costs nothing until you use
it, and unwatching your last device restores the unnarrowed dashboard. The list
lives for the session only. `/watched` filters the table down to it.

The one cost: an unwatched device is still probed **once**, when it arrives, so
its NAME, TYPE, OS and ports are filled in — you need those to decide what is
worth watching. What it loses is the repeat: its `LAT` freezes at that first
reading and `LINK` stays `—`, because telling Wi-Fi from Ethernet needs several
latency samples over time (see [docs/classification.md](docs/classification.md)).

`n` toggles notifications for the session without restarting: the event log
keeps every join and leave either way, they just stop interrupting. The footer
says `notifications off` while muted, and `notify-send unavailable` when the
command is missing — that one the key cannot fix. Starting with `-no-notify`
still lets you switch them on later.

Useful flags: `-interval` (sweep period, default 10s), `-miss-threshold`
(sweeps a device must miss before it counts as offline, default 2),
`-forget-after` (how long offline devices stay in the table, default 30m),
`-no-deep-scan`, `-no-notify`, `-nmap-sudo`. `lanscan -h` lists them all.

## Run it in the background

`-headless` drops the UI and prints one line per event, so the monitor can be
supervised by whatever you already use:

```bash
lanscan -headless | tee -a ~/.local/state/lanscan.log
```

Desktop notifications go through `notify-send`, which needs the DBus address of
your graphical session — so run it from within that session rather than as a
system-wide daemon.

## How it works

**Presence comes from ARP, not from `nmap` or `ping`.** A single raw socket
does two jobs at once:

- An **active sweep**, every `-interval`, broadcasts an ARP request to every
  device already in the table plus a slice of the addresses never heard from.
  Requests are spaced 2ms apart, because handing the kernel 254 frames at once
  makes Wi-Fi drop replies rather than deliver them faster — which is why the
  slice is rationed rather than covering the whole subnet, and why a sweep
  costs the same on a /16 as on a /24.
- A **passive listener** reads every ARP packet the interface sees. Devices
  announce themselves when they join, so joins usually appear *immediately*
  rather than on the next sweep.

Leaving cannot work the same way. There is no goodbye packet in ARP — the only
evidence a device is gone is silence when you ask. So departures are detected
by the sweep, and debounced: a device must miss `-miss-threshold` consecutive
sweeps before it counts as offline. Without that, Wi-Fi power saving (which
makes devices skip the occasional ARP reply while very much still connected)
produces a steady stream of false disconnect alerts.

Genuinely event-driven departure detection only exists at the access point,
which is where 802.11 deauth frames are visible. That needs the router's
internals, not a machine sitting on the LAN.

### Identifying devices

No single signal is reliable, so several weak ones are combined:

| Signal | What it gives | Caveat |
| --- | --- | --- |
| MAC OUI | vendor | absent for phones (see below) |
| Locally-administered bit | "this MAC is randomized" | a Wi-Fi privacy feature, so it also settles the link type |
| mDNS / NetBIOS / reverse DNS | hostname, and an OS hint from *which* one answered | depends on the device's privacy settings |
| ICMP TTL | OS family — 64 Unix-ish, 128 Windows | nothing finer than that |
| Latency floor and spread | wired vs Wi-Fi | judged over several samples, never one; anything ambiguous reports as unknown |
| `nmap -sV -O` open ports | device role | slow; see below |

Modern phones randomize their MAC when joining Wi-Fi, so vendor lookup
legitimately returns nothing for them — the table says `randomized` rather
than pretending the device is unknown. A device with *no* open ports at all is
itself strong evidence of a phone or tablet, since they ship locked down.

The `nmap` fingerprint takes tens of seconds per host, so it runs **once per
newly discovered device**, in the background, never on the polling loop. OS
detection additionally needs root, which `CAP_NET_RAW` on this binary does not
confer on the `nmap` it spawns; without `-nmap-sudo` you still get service
detection and the TTL-based OS family, but no full fingerprint.

A label ending in `?` was inferred from circumstantial evidence; one without
was observed. **[docs/classification.md](docs/classification.md) covers every
column** — the precedence each inference follows, the thresholds it uses, and
where it gives up and prints `—`.

## Layout

| Path | Role |
| --- | --- |
| `internal/netif` | interface and subnet detection |
| `internal/scan` | ARP sweep and passive listener |
| `internal/probe` | ICMP latency/TTL, hostname lookup, nmap deep scan |
| `internal/device` | the per-device record and every inference heuristic |
| `internal/monitor` | the state machine: debounce, events, probe scheduling |
| `internal/ui` | the bubbletea dashboard |
| `internal/mocks` | shared test doubles for the `Scanner` and `Prober` interfaces |

All device state lives in one goroutine (`monitor.Run`) and changes only in
response to messages. Probes run concurrently and report back over channels,
so nothing slow ever blocks the state machine or the UI.

`monitor` depends on the `Scanner` and `Prober` interfaces rather than on
`scan` and `probe` directly, so the state machine can be driven by the fakes in
`internal/mocks` — the real ones need a raw socket and root.

[`docs/architecture.md`](docs/architecture.md) walks through the runtime in
diagrams: how joins and leaves are detected differently, the device lifecycle,
and why a disconnect takes ~20 seconds to show up.

```bash
make test              # go test ./...
go test ./... -race    # the monitor is concurrent; this is the one that matters
```
