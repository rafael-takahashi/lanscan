# How lanscan works

## The core idea

One goroutine owns every device record. Nothing else touches it.

Discovery, latency probes, name lookups and nmap runs all happen elsewhere and
report back as messages; the owning goroutine (`monitor.Run`) applies them one
at a time. That is what keeps a five-minute nmap scan from blocking the table,
and why the UI never needs a lock.

```mermaid
flowchart LR
    W["the wire"] --> S["scan<br/>ARP in, ARP out"]
    S -- "Sighting" --> M["monitor<br/>owns every device record"]
    M -- "Event · snapshot" --> V["ui or headless"]
    M -- "spawn" --> P["probe workers<br/>ping · hostname · nmap"]
    P -- "probeResult" --> M
```

Everything below is a consequence of that shape, plus one fact about networks:
**a device announces its arrival, but nothing announces its departure.**

## Joins are heard; leaves are inferred

A device joining a network immediately ARPs for its gateway. `scan.Listen` is
already reading every ARP packet on the interface, so the row appears within a
second — no polling involved.

A device leaving sends nothing. Silence is not a packet, so absence can only be
inferred by asking repeatedly and noticing no answer. That is what the sweep is
for: every `SweepInterval`, broadcast an ARP request to a list of addresses and
see who replies.

| | How | Delay |
| --- | --- | --- |
| **Join** | passive ARP, backed up by the sweep | ~1 s |
| **Leave** | absent from N consecutive sweeps | 12–22 s |

Reacting to a single missed sweep would be faster and wrong: Wi-Fi power saving
makes present devices skip sweeps routinely. So a device must miss
`MissThreshold` (2) of them, and `reconcile` only counts a miss when the device
was last seen *before* that sweep started:

| Time | What happens |
| --- | --- |
| 0 s | device answers sweep *k* |
| 2 s | reconcile — last seen after the sweep began, so Misses = 0 |
| 12 s | reconcile — missed sweep *k+1*, Misses = 1 |
| 22 s | reconcile — missed sweep *k+2*, Misses = 2 → offline, `EventLeave` |

Detection lands two sweeps plus `ReplyGrace` after the last reply, so 12–22 s
depending on where in the cycle the device dropped. `ReplyGrace` (2 s) is the
pause before a sweep is declared finished, so replies still in flight count
against the sweep that asked for them.

## What a sweep asks, and why it isn't the whole subnet

Requests are spaced `RequestSpacing` (2 ms) apart, because handing the kernel
254 frames at once makes Wi-Fi drop replies rather than deliver them faster.
That pacing makes a sweep's duration proportional to how many addresses it
asks about — and asking about every address in the subnet made it proportional
to the *prefix*, which a /16 turns into 131 s against a 10 s interval.

So the sweep is two jobs, and only one of them scales with the prefix:

| Job | Asks | Cost scales with |
| --- | --- | --- |
| **Presence** — has a known device gone quiet? | every device in the table | number of devices (~tens) |
| **Discovery** — is there anything at an address we've never heard from? | a slice of the address space | bounded by `DiscoveryBudget` |

Presence is what `reconcile` needs, and it never needed the address space at
all. Discovery walks the rest on a cursor that advances each tick and wraps at
the end, spending at most `DiscoveryBudget` (1 s, so 500 addresses at the
default spacing) per tick. A /24 is therefore covered in a single tick exactly
as before; a /16 takes minutes per pass, and says so at startup.

That the walk is slow on a large subnet costs little, because discovery is a
backstop: a device that joins announces itself, and the listener hears it in
about a second. Only a host that was already online, has stayed silent, and
was never seen before waits for the walk to reach it.

A sweep therefore has a fixed ceiling on its duration whatever the subnet, and
`startSweep` still refuses to begin one while another is in flight — reachable
with an `-interval` shorter than a sweep plus its grace. The skipped tick is
reported once, since it means the configuration, not the network, needs
changing.

## A device's life

```mermaid
stateDiagram-v2
    [*] --> Online: first sighting
    Online --> Offline: missed MissThreshold sweeps
    Offline --> Online: sighting returns
    Offline --> [*]: silent for ForgetOffline
```

Devices are keyed by IP **and** MAC, so a phone returning on a new DHCP lease
is a new row rather than a silently mutated one. `ForgetOffline` (30 min) then
stops MAC-randomising phones accumulating forever. `addSelf` seeds the table
with this machine, which never answers its own ARP requests.

## Filling in the details

A sighting carries only an IP and a MAC. Everything else is filled in by worker
goroutines that report back over `m.probes`, so nothing slow blocks the state
machine. Each has its own policy about when it is worth repeating:

| Job | When it runs | Why |
| --- | --- | --- |
| Vendor lookup | on sighting, in-process | local OUI database, no round trip |
| `Ping` | once per sweep interval per device | latency and TTL; arrivals skip the throttle so a new row isn't blank |
| `Hostname` | until it succeeds, retried every 5 min | devices often start answering mDNS only later |
| `DeepScan` | once per device, ever | `nmap -sV -O` costs minutes |

## The sweep is cheap; the probes are not

These two are easy to conflate, and the difference is what the watch list acts
on. A sweep asks its whole target list with one broadcast frame each — about 60
bytes, from a single goroutine — and gets back one bit per device: answered or
not. That bit is the entire basis of STATUS and of the join and leave events.

The probes above are per-device work with per-device cost: a goroutine and an
ICMP round trip every interval, three concurrent name lookups retried until one
answers, and an `nmap` run measured in minutes.

So the watch list (`space` in the TUI, `Monitor.SetWatched`) rations the probes
and leaves the sweep alone. Narrowing the sweep would save almost nothing and
cost correctness: the passive listener keeps hearing unwatched devices whatever
the list says, so a device dropped from the sweep would sit at a stale status
rather than disappear.

It rations only the *recurring* probes. `enrich` already separates arrival from
routine, and the gate goes on the routine half:

| | Unwatched | Watched |
| --- | --- | --- |
| ARP sweep | every tick | every tick |
| Arrival probes (ping, hostname, nmap) | once | once |
| Recurring ping | never | every interval |
| Hostname retries | never | every 5 min |

Gating arrival too would be self-defeating: NAME, TYPE, OS and the port list are
what a watch list is chosen from, so a device has to be described before it can
be judged not worth describing. The price is that an unwatched device's `LAT` is
its arrival reading forever and its `LINK` stays unknown — `Connection()` needs
at least three samples before it will call anything Ethernet.

`Hostname` asks mDNS, NetBIOS and reverse DNS concurrently — each can time out
independently, so in parallel the cost is the slowest rather than the sum — and
then waits for all three and keeps the most specific answer. Ranking by arrival
would be worse: the router usually replies first, from its DHCP table, with a
staler name than the device would give for itself.

*Which* source answered is kept too, as `Device.NameSource`. Only a Windows
networking stack answers NetBIOS, and Windows also drops ICMP echo by default —
so the hosts that leave `OSFamily` with no TTL to read are the very ones that
name themselves over NetBIOS. It ranks below the TTL, since Samba makes Linux
answer NetBIOS as well.

## Two inferences worth knowing about

Both live in `internal/device`, and both prefer saying nothing to guessing.

**Link type.** Wi-Fi's signature is variance, not slowness: a station that just
transmitted answers in 1–3 ms, as fast as a wired host, and the same station
answers in 15 ms once it has to wait for a beacon to wake. So a single round
trip proves nothing, and `Connection()` reasons over a ring of recent samples —
free, since every sweep pings anyway. The rules, in order:

1. It's us → unknown.
2. Randomized MAC → **Wi-Fi**. MAC randomization is an 802.11 privacy feature;
   wired NICs don't do it, so the address settles the question.
3. We are on Wi-Fi ourselves → unknown. Our own radio's jitter is in every
   measurement, leaving nothing in the numbers to compare.
4. Floor ≥ 3 ms or spread ≥ 2 ms → **Wi-Fi**.
5. Floor ≤ 1 ms and spread ≤ 1 ms, over at least 3 samples → **Ethernet**.
   Real wired hosts sit at 0.1–0.6 ms with almost no variation.
6. Anything else → unknown.

**OS family.** On a flat LAN there is no router to decrement TTL, so the TTL
that arrives is the sender's *initial* TTL: 64 means Unix-ish, 128 means
Windows. That is all it can tell us, and only the raw ICMP socket can see it.

## The ICMP socket, and why there are two

`Ping` prefers a raw `ip4:icmp` socket because only that exposes the reply's
TTL. It falls back to the unprivileged datagram socket, which still measures
latency but reports TTL 0.

The two are not interchangeable in the code. `icmp.PacketConn.WriteTo` passes
the destination address straight to the underlying connection, so each socket
accepts exactly one address type, and each hides some information:

| | Address type | TTL | Echo ID |
| --- | --- | --- | --- |
| raw `ip4:icmp` | `*net.IPAddr` | visible | ours, so it can be matched |
| datagram `udp4` | `*net.UDPAddr` | always 0 | rewritten by the kernel |

Getting the address type wrong fails every write with `EINVAL`, which surfaces
as a permanently empty LINK/LAT column rather than as an obvious error — so a
raw socket that opens but cannot send re-dials as a datagram socket. A raw
socket also sees *every* ICMP packet on the host, which is why replies are
filtered by peer and by echo identity before being believed.

Failures are logged once, not once per device per sweep: an empty latency
column is otherwise indistinguishable from a device not yet measured.

## Front ends

Both consume the same `Events()` channel; the TUI additionally polls
`Devices(ctx)` for a sorted snapshot, served from the state goroutine so the UI
never touches the device map.

- **TUI** (`internal/ui`) — Bubbletea: device table, event log, detail pane.
- **Headless** (`--headless`) — one line per event on stdout, for systemd.

`emit` drops events rather than blocking when nobody is draining the log, so a
stalled front end can never wedge the state machine.
