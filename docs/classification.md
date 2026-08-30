# How lanscan classifies devices

Almost nothing in the table is measured directly. A device never tells you
what it is; it leaks evidence, and each column is an inference over that
evidence. This document says what the evidence is for each column, in what
order it is consulted, and where the inference gives up.

## The `?` convention

A label ending in `?` was inferred from circumstantial evidence. A label
without one was observed.

`Windows PC` in TYPE means nmap connected to the host's SMB port. `Windows?`
in OS means its packets arrived with a hop limit of 128, which Windows uses —
and so does anything else that sets 128. The two can agree while resting on
very different footing, so the marker is the difference between "I saw this"
and "this is what the numbers suggest".

Only inferred labels carry it: an nmap fingerprint, a gateway address, an open
port and a randomized MAC bit are all facts, and print bare.

## STATUS — the `●` / `○` dot

Presence comes from ARP, never from ping or nmap. A device is online from the
moment any ARP packet carries its address, whether solicited by our sweep or
merely overheard.

Absence is harder, because ARP has no goodbye packet: the only evidence of a
departure is silence when asked. So offline is debounced — a device must miss
`-miss-threshold` consecutive sweeps (default 2) before the dot empties.
Without that, Wi-Fi power saving produces a steady stream of false departures,
since a station that skips one ARP reply is usually still very much connected.

Offline devices stay in the table for `-forget-after` (default 30m) and are
then dropped. Going offline also clears the device's latency history, so a
phone that returns on a different link is not judged on how it behaved on the
old one.

*Code: `internal/scan`, `internal/monitor/state.go`.*

## VENDOR — the MAC's first three bytes

The OUI (the 24-bit prefix of the MAC) is registered to a manufacturer.
lanscan reads whichever OUI database the system already has — nmap's
`mac-prefixes` first, then hwdata's `oui.txt` — rather than shipping a copy,
and degrades to an empty vendor if neither exists.

The column shows a shortened form (`Giga-byte`, not `Giga-byte Technology
Co.,Ltd.`); the detail box below shows the full registry name. Four outcomes:

| Shown | Meaning |
| --- | --- |
| a name | the OUI is registered and the database knew it |
| `randomized` | the MAC's locally-administered bit is set: the device generated the address itself, so there is no vendor to find |
| `(unknown)` | a real burned-in OUI that the database did not contain |
| `-` | no MAC at all |

`randomized` is the common case for phones. It is a deliberate 802.11 privacy
feature, not a lookup failure, which is why it is spelled out rather than left
blank — and it doubles as proof the device is on Wi-Fi.

*Code: `internal/oui`, `device.VendorLabel`.*

## NAME — three protocols, most specific wins

All three name protocols are queried in parallel, and lanscan waits for all of
them. Returning on the first answer would rank the sources by latency, and the
quickest responder is usually the vaguest one. The order of preference is:

1. **mDNS** — the name the device chose for itself.
2. **NetBIOS** — Windows and Samba announce here.
3. **Reverse DNS** — whatever the router recorded at lease time, often stale
   or generic.

Which protocol answered is kept alongside the name, because it is a signal in
its own right: it feeds the OS fallback below.

*Code: `internal/probe/hostname.go`.*

## LAT — one ICMP echo per sweep

The number is the most recent round trip, in milliseconds. `—` means no reply.

That is unremarkable: Windows' firewall drops ICMP echo by default, and
sleeping devices ignore it. An unanswered echo is not treated as a fault, and
is not recorded as a latency sample — a timeout says nothing about how fast
the link is. lanscan only complains when *no* device on the network has ever
answered, which points at the probe rather than at the hosts.

The last 8 successful samples are kept per device, and they are what LINK
reasons over.

A device that is **not on the watch list** is pinged once, on arrival, and not
again — so its LAT is that first reading rather than a live one. Watch it with
`space` to have it measured every sweep.

*Code: `internal/probe/ping.go`, `device.RecordLatency`.*

## LINK — Ethernet or Wi-Fi, from the shape of the latency

Two structural signals outrank any measurement:

- A **randomized MAC** settles it as Wi-Fi. Wired NICs do not randomize.
- If **our own interface is wireless**, LINK is always unknown: our radio's
  jitter lands in every measurement we take, leaving nothing in the numbers to
  tell the two link types apart.

Otherwise the samples decide, on two statistics: the **floor** (the best the
path ever managed, the closest thing to the link's true cost) and the
**spread** (best to worst). Wired paths on a LAN are fast and steady; Wi-Fi
scatters, because a station that must wait for the next beacon to wake answers
many times slower than the same station moments earlier.

| Verdict | Condition |
| --- | --- |
| `Wi-Fi` | floor ≥ 3.0ms **or** spread ≥ 2.0ms |
| `Ethernet` | at least 3 samples **and** floor ≤ 1.0ms **and** spread ≤ 1.0ms |
| `—` | anything else, including the first two samples of a fast host |

The asymmetry is deliberate. One lucky sample from an awake Wi-Fi station is
indistinguishable from a wired host, so a wired claim needs corroboration
while a Wi-Fi claim does not.

This is why LINK reads `—` for devices that are not on the watch list: they are
pinged once and so can never reach the three samples an Ethernet verdict needs.
A randomized MAC still settles it for free, since that signal costs no probe.

*Code: `device.Connection`.*

## OS — three sources, in descending order of evidence

1. **The nmap fingerprint** (`-O`), when there is one. Printed verbatim, no
   `?`. Guesses below 90% accuracy are discarded, as are guesses about hosts
   with no open ports — nmap emits confident-looking matches across wildly
   unrelated device models in that situation.
2. **The ICMP TTL**, as it arrived. On the same subnet there is no router to
   decrement it, so it is the sender's initial hop limit: `>128` →
   `network gear?`, `>64` → `Windows?`, otherwise `Linux/Unix?`. This
   separates the Windows default (128) from the Unix one (64) and nothing
   finer.
3. **Which protocol knew the hostname.** NetBIOS → `Windows?`. This only ever
   fires for hosts that gave no TTL, which is largely Windows — its firewall
   drops ICMP echo while still answering NetBIOS. It ranks below the TTL
   because Samba makes Linux answer NetBIOS too. mDNS is deliberately not the
   mirror of this: it spans Apple, Linux and Android, which is not an OS
   family worth naming.

Note that source 1 is usually absent. OS fingerprinting needs real root —
`CAP_NET_RAW` on this binary does not confer it on the `nmap` it spawns — so
without `-nmap-sudo` you get service detection but no `<osmatch>`, and OS
falls through to the TTL guess. That is why a host can read `Windows PC` in
TYPE and `Windows?` in OS at the same time.

*Code: `device.OSFamily`, `internal/probe/deepscan.go`.*

## TYPE — four inferences, first match wins

1. **Role on the network.** `Router` if the address is the default gateway,
   `This machine` if it is us. Both are facts about our own routing table.
2. **A distinctive open port.** First match in this list wins, so specific
   services precede generic ones:

   | Port | Type |
   | --- | --- |
   | 62078 | `iPhone/iPad` |
   | 9100, 631, 515 | `Printer` |
   | 8009 | `Chromecast` |
   | 7000, 5000 | `Apple` |
   | 445, 139, 135, 5357, 3389 | `Windows PC` |
   | 548 | `Mac / NAS` |
   | 22 | `Linux (SSH)` |
   | 53 | `DNS server` |

3. **Silence.** Having actually looked and found *nothing* open is strong
   evidence in itself: phones and tablets ship locked down. A scanned host
   with no open ports is `Phone/tablet` if its MAC is randomized, `Wi-Fi
   client` if it is on Wi-Fi, else `Client`. Not having looked yet says
   nothing, so this needs a completed deep scan.
4. **Weak signals.** A randomized MAC alone gives `Phone/tablet?` — it is a
   Wi-Fi client by construction, and what stays uncertain is only whether it
   is a phone rather than a laptop. Failing that, TYPE falls back to the OS
   family, which carries its own `?`.

*Code: `device.Type`.*

## The deep scan

Steps 2 and 3 of TYPE, and step 1 of OS, all come from `nmap -sV`
(plus `-O --osscan-limit` under `-nmap-sudo`). It takes tens of seconds per
host, so it runs **once per newly discovered device**, in the background,
never on the polling loop — a device is never re-fingerprinted while it stays
in the table. Pass `-no-deep-scan` to skip it entirely; TYPE then rests on the
role and weak-signal steps alone.

*Code: `internal/probe/deepscan.go`, `monitor.scheduleDeepScan`.*
