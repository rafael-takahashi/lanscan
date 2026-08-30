# How lanscan works

A tour of the runtime: what discovers devices, what decides they are gone,
and how the pieces stay decoupled. Package layout is in the source; this
document covers the behaviour you cannot read off a file listing.

## The shape of it

Three long-lived goroutines and a pool of short-lived probes. The monitor owns
all device state and is the only thing allowed to mutate it; everything else
talks to it over channels.

```mermaid
flowchart LR
    subgraph kernel[" "]
        NIC["raw ARP socket<br/>(CAP_NET_RAW)"]
    end

    subgraph scanpkg["scan.Scanner"]
        LISTEN["Listen<br/>reads every ARP packet"]
        SWEEP["Sweep<br/>broadcasts a request per host"]
    end

    subgraph monitorpkg["monitor.Monitor"]
        DISPATCH["Run / dispatch<br/>single goroutine, owns all state"]
        TABLE[("devices map")]
    end

    subgraph probepkg["probe workers (one goroutine per job)"]
        PING["Ping<br/>ICMP echo"]
        NAME["Hostname<br/>mDNS · NetBIOS · rDNS"]
        DEEP["DeepScan<br/>nmap, once per device"]
    end

    FRONT["ui.Model (TUI)<br/>or headless printer"]
    NOTIFY["notify"]

    NIC --> LISTEN
    SWEEP --> NIC
    LISTEN -- "Sighting" --> DISPATCH
    DISPATCH -- "sweep tick" --> SWEEP
    DISPATCH <--> TABLE
    DISPATCH -- "spawn" --> PING & NAME & DEEP
    PING & NAME & DEEP -- "probeResult" --> DISPATCH
    DISPATCH -- "Event" --> FRONT
    DISPATCH -- "Devices() snapshot" --> FRONT
    FRONT --> NOTIFY
```

The two interfaces in `monitor/deps.go` (`Scanner`, `Prober`) exist so the
state machine can be driven by fakes: the real implementations both need a raw
socket, which would otherwise make the monitor untestable without root.

## Discovery is two mechanisms, not one

This asymmetry explains most of the observable behaviour.

| | Mechanism | Latency to detect |
|---|---|---|
| **Join** | passive ARP + sweep reply | ~instant (a joining device ARPs for its gateway immediately) |
| **Leave** | absence across N sweeps | 12–22 s with defaults |

A join announces itself: a device coming onto the network emits unsolicited
ARP requests, and `Listen` is already watching every packet on the interface,
so the row appears before the next sweep tick. A departure emits nothing.
Silence is not a packet, so absence can only be *inferred* by polling — and
inferring it too eagerly is wrong, because Wi-Fi power saving makes present
devices skip individual sweeps.

```mermaid
sequenceDiagram
    autonumber
    participant D as Device
    participant S as scan.Scanner
    participant M as monitor.dispatch
    participant P as probe workers
    participant U as Front end

    Note over D,S: join — event-driven
    D->>S: gratuitous ARP / request for gateway
    S->>M: Sighting{Passive: true}
    M->>M: observe → new device, Status = Online
    M->>U: EventJoin
    M->>P: enrichArrival (ping + hostname + deep scan)
    P-->>M: probeResult
    M->>M: applyProbe → latency, TTL, name, OS, ports

    Note over M,S: sweep — polling, every SweepInterval
    M->>S: Sweep(spacing)
    S->>D: ARP request per host address
    D-->>S: ARP reply
    S->>M: Sighting{Passive: false}
    S-->>M: sweepDone(startedAt) after ReplyGrace
    M->>M: reconcile(startedAt)
```

`reportSweepDone` deliberately waits `ReplyGrace` (2 s) after the last request
is written before reporting the sweep finished, so replies still in flight are
counted against that sweep rather than against the next one.

## Device lifecycle

```mermaid
stateDiagram-v2
    [*] --> Online: first sighting — EventJoin, enrichArrival
    Online --> Online: sighting resets Misses to 0
    Online --> Offline: Misses reaches MissThreshold — EventLeave
    Offline --> Online: sighting returns — EventJoin, FirstSeen reset
    Offline --> [*]: silent for ForgetOffline — row dropped
```

Devices are keyed by IP **and** MAC (`device.Key`), so a phone returning on a
new DHCP lease is a new row rather than a silently mutated one. `ForgetOffline`
(30 min) then stops MAC-randomising phones from accumulating forever.

`addSelf` seeds the table with this machine, which never answers its own ARP
requests and would otherwise be permanently invisible.

## Why a disconnect takes ~20 seconds

With defaults — `SweepInterval` 10 s, `ReplyGrace` 2 s, `MissThreshold` 2 —
`countMiss` only counts a miss when `LastSeen` predates the sweep's start, so a
device must sit out two whole sweeps:

```mermaid
sequenceDiagram
    participant D as Device
    participant S as Sweep
    participant M as reconcile

    Note over D: t=0s · answers sweep k
    D-->>S: ARP reply
    S->>M: sweepDone(k)
    Note over M: t=2s · LastSeen after start → Misses = 0
    Note over D: t≈2s · leaves the network
    S->>M: sweepDone(k+1), no reply
    Note over M: t=12s · Misses = 1 — below threshold
    S->>M: sweepDone(k+2), no reply
    Note over M: t=22s · Misses = 2 → Offline, EventLeave
```

Detection lands **2 sweeps + ReplyGrace after the last reply**, so 12–22 s
depending on where in the cycle the device dropped. Lowering `MissThreshold` to
1 halves it and reintroduces false disconnects from power-saving Wi-Fi clients;
lowering `SweepInterval` costs ARP traffic on every device in the subnet.

## Enrichment

A sighting only carries an IP and a MAC. Everything else in the table is filled
in afterwards by workers that report back over `m.probes`, so nothing slow ever
blocks the state machine.

```mermaid
flowchart TD
    OBS["observe(sighting)"] --> MODE{"new or rejoining?"}
    MODE -- yes --> ARRIVAL["enrichArrival"]
    MODE -- no --> ROUTINE["enrichRoutine"]

    ARRIVAL --> PING & NAME & DEEP
    ROUTINE --> PING & NAME

    PING["schedulePing<br/>throttled to one per SweepInterval;<br/>arrival bypasses the throttle"]
    NAME["scheduleHostname<br/>skipped once named;<br/>retried after HostnameRetry (5 min)"]
    DEEP["scheduleDeepScan<br/>once per device, ever;<br/>needs nmap"]

    PING & NAME & DEEP --> RESULT["probeResult → m.probes"]
    RESULT --> APPLY["applyProbe (back on the state goroutine)"]
```

Vendor comes from the OUI database at sighting time — no network round trip.
`Hostname` races mDNS, NetBIOS and reverse DNS in parallel and takes the first
answer, since each can time out independently and *which* source answers is
itself a hint about the OS.

## The latency probe's two sockets

`Ping` prefers a raw `ip4:icmp` socket because only that exposes the reply's
TTL, which on a flat LAN is the sender's *initial* TTL and so hints at the OS
family (64 → Linux/Android, 128 → Windows). The unprivileged datagram socket
still measures latency but reports TTL 0.

The catch: `icmp.PacketConn.WriteTo` forwards the destination address to the
underlying connection untouched, so each socket accepts exactly one address
type. Getting this wrong fails *every* write with `EINVAL` and leaves the
LINK/LAT column silently empty.

```mermaid
flowchart TD
    START["Ping"] --> RAW{"dialRawICMP<br/>succeeds?"}
    RAW -- "yes (CAP_NET_RAW)" --> RSOCK["raw ip4:icmp<br/>destination: *net.IPAddr<br/>TTL visible"]
    RAW -- no --> DSOCK["datagram udp4<br/>destination: *net.UDPAddr<br/>TTL 0"]

    RSOCK --> SEND{"write accepted?"}
    SEND -- no --> FALLBACK["sendFailure → re-dial on the datagram socket"]
    FALLBACK --> DSOCK
    SEND -- yes --> AWAIT["awaitEchoReply"]
    DSOCK --> AWAIT

    AWAIT --> MATCH{"from the right peer,<br/>and our own echo?"}
    MATCH -- no --> AWAIT
    MATCH -- yes --> DONE["PingResult{LatencyMS, TTL}"]
```

Two details worth knowing before touching this code:

- A raw socket sees **every** ICMP packet on the host, not just replies to us,
  so `awaitEchoReply` filters by peer and by echo identity. The unprivileged
  socket rewrites the echo ID to the kernel's port number, so only the sequence
  number is dependable there — hence `icmpSocket.raw` travelling with the
  connection.
- A failure is reported to the log **once** (`reportPingFailure`), not once per
  device per sweep. An empty LINK/LAT column is otherwise indistinguishable
  from a device that simply hasn't been measured yet.

## Inferring the link type

Wi-Fi's signature is **variance, not slowness**. A station that has just
transmitted answers in 1–3 ms, as fast as a wired host; the same station
answers in 15 ms once it has to wait for the next beacon to wake. So a single
round trip cannot tell the links apart, and reading one as if it could labels
phones "Ethernet" whenever the ping happens to catch them awake.

`Connection()` therefore reasons over a small ring of recent samples — free,
since every sweep pings anyway — and lets two structural signals outrank the
measurement entirely.

```mermaid
flowchart TD
    START["Connection()"] --> SELF{"IsSelf?"}
    SELF -- yes --> UNK["— (unknown)"]
    SELF -- no --> RAND{"randomized MAC?"}
    RAND -- yes --> WIFI["Wi-Fi"]
    RAND -- no --> OBS{"we observe from<br/>a wireless interface?"}
    OBS -- yes --> UNK
    OBS -- no --> PROFILE["latency profile:<br/>floor = min, spread = max − min"]

    PROFILE --> SLOW{"floor ≥ 3 ms<br/>or spread ≥ 2 ms?"}
    SLOW -- yes --> WIFI
    SLOW -- no --> TIGHT{"≥ 3 samples,<br/>floor ≤ 1 ms, spread ≤ 1 ms?"}
    TIGHT -- yes --> ETH["Ethernet"]
    TIGHT -- no --> UNK
```

The two shortcuts are worth stating plainly:

- **A randomized MAC is a Wi-Fi client by construction.** MAC randomization is
  an 802.11 privacy feature; wired NICs don't do it. Asserting "Ethernet" for
  an address we simultaneously label "randomized" is self-contradictory.
- **A wireless observer cannot classify anything.** Our own radio's jitter is
  in every measurement we take, so on a laptop the numbers carry no signal and
  the column stays empty rather than lying.

The floor (the best the path ever managed) approximates the link's true cost;
the spread is what exposes power-save cycling. Real wired hosts on a LAN sit at
0.1–0.6 ms with almost no variation, which is why a wired claim needs both a
sub-millisecond floor *and* three samples to back it.

## Front ends

Both consume the same `Events()` channel; the TUI additionally polls
`Devices(ctx)` for a sorted snapshot, which is served from the state goroutine
so the UI never touches the device map directly.

- **TUI** (`internal/ui`) — Bubbletea, alt screen, device table + event log.
- **Headless** (`--headless`) — one line per event on stdout, for systemd.

`emit` drops events rather than blocking when nobody is draining the log, so a
stalled front end can never wedge the state machine.
