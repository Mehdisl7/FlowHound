# FlowHound

> A **passive** network traffic analyzer: reconstructs conversations between hosts and detects malicious behavior (port scans, DNS tunneling, beaconing).

FlowHound takes a network capture (`.pcap`) or listens on a live interface,
reconstructs the **conversations** between machines, computes statistics, then
looks for suspicious behavior. It is a simplified, educational take on network
monitoring tools like [Zeek](https://zeek.org/) or
[Suricata](https://suricata.io/).

Analysis is **passive**: the tool only observes and reads. It never sends a
packet and never modifies anything on the network. Only analyze your own
captures or traffic you are authorized to inspect.

---

## Roadmap

- [x] **STEP 1 — Pipeline foundation**
  - [x] Read pcap files (streamed, suitable for large captures)
  - [x] Decode Ethernet / IP / TCP / UDP / DNS layers
  - [x] Flow engine: aggregate packets by 5-tuple, bidirectional
  - [x] Global statistics: protocols, top talkers, volumes
  - [x] Command-line interface with a text summary
  - [x] Unit tests (pytest) and continuous integration (GitHub Actions)
- [x] **STEP 2 — Detection engine**
  - [x] Plugin-based detector architecture (`Detector` interface)
  - [ ] Port scan detector
  - [ ] Beaconing detector (temporal regularity)
  - [ ] DNS tunneling detector (length + Shannon entropy)
- [ ] **STEP 3 — Visual deliverable**
  - [ ] Export results as structured JSON
  - [ ] HTML report with charts (timeline, protocol breakdown)
  - [ ] Polished live-capture mode

---

## Why this project

A network carries thousands of isolated packets that, taken one by one, tell no
story. FlowHound builds a three-stage **value chain**, the way a SOC analyst
would:

1. **Make it readable** — turn raw bytes into structured packets *(capture + parsing)*.
2. **Make it meaningful** — turn isolated packets into conversations between machines *(flow engine)*.
3. **Make it actionable** — go from "here is what happened" to "here is what is suspicious, and why" *(detectors + report)*.

---

## Architecture

The project follows the principle of **one responsibility per module**. Data
flows down a pipeline and is transformed at each stage.

capture (pcap / live)
        |
        v
  layer parsing (L2 -> L4 -> L7) -- Ethernet, IP, TCP/UDP, DNS
        |
        v
  flow engine (key = 5-tuple) -- aggregates packets into conversations
        |
        +--> statistics (protocols, top talkers, volumes)
        |
        +--> detector engine (plugin rules)
                   |
                   v
            report (text; JSON + HTML coming)



| Module                       | Role                                                        |
|------------------------------|-------------------------------------------------------------|
| `flowhound/capture.py`       | brings packets in (pcap file or live interface)             |
| `flowhound/parsing.py`       | decodes layers into a stable `PacketInfo` structure         |
| `flowhound/flows.py`         | groups packets into conversations (`Flow`) by 5-tuple       |
| `flowhound/stats.py`         | global summary (protocols, top talkers, volumes)            |
| `flowhound/detectors/`       | plugin-based detection engine (`Detector` interface)        |
| `flowhound/report/`          | result export *(step 3)*                                    |
| `flowhound/cli.py`           | wires everything together and presents the result           |

---

## Key concepts

### The 5-tuple and bidirectional normalization

A network conversation is identified by its **5-tuple**: (source IP, source port, destination IP, destination port, protocol)


Important: a conversation is **bidirectional**. Packets A->B and B->A belong to
the *same* exchange. The flow engine therefore "normalizes" the key (it orders
the two endpoints canonically) so both directions land in the same flow, while
still tracking the direction of each packet -- which lets it count upstream and
downstream bytes separately.

### Separating parsing from flows

Parsing produces `PacketInfo` objects; the flow engine consumes them. Thanks to
this separation, the flow engine can be tested **without scapy**, by crafting
`PacketInfo` objects by hand. That is what makes the tests fast and
deterministic.

### The plugin-based detector architecture

Each detector inherits a common `Detector` interface and implements an
`analyze(flows) -> List[Alert]` method. The engine does not know the detectors
individually: it only knows they honor that contract. **Adding a detector = creating
a file and adding it to `default_detectors()`.** Nothing else in the code
changes. This is the open/closed principle (open for extension, closed for
modification).

---

## The detectors

| Detector     | Behavior detected                         | Method                                                        |
|--------------|-------------------------------------------|---------------------------------------------------------------|
| `port_scan`  | Reconnaissance of a target's services     | Counting distinct destination ports per (source, target) pair |
| `beaconing`  | Regular callbacks to a C2 server          | Coefficient of variation of intervals between connections     |
| `dns_tunnel` | Data exfiltration hidden in DNS           | Length and Shannon entropy of DNS queries                     |

### Port scan

During reconnaissance, an attacker probes many ports of a target. Signature: a
single source IP contacts many **distinct ports** of the same target, usually in
a very short time. Alert severity rises with the number of ports and the speed
of the sweep.

### Beaconing

Malware periodically "calls home" to its command-and-control (C2) server, like a
heartbeat. We group connections by destination, compute the **intervals**
between successive connections, then their **coefficient of variation**
(standard deviation / mean). A value close to 0 signals an automated rhythm,
whereas a human produces irregular intervals.

### DNS tunneling

DNS is almost always allowed to leave a network. Attackers hide data by encoding
it in the **subdomain** of a query, which then becomes abnormally **long** and
**random**. We measure the length and the **Shannon entropy** of each query
(`cdn.google.com` has low entropy; `a9f3k2q7x1m8z4b6.evil.example` has high
entropy), and watch for a flood of distinct subdomains under the same parent
domain.

---

## Installation

```bash
git clone git@github.com:YOUR-USERNAME/flowhound.git
cd flowhound
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

---

## Usage

Generate a demo capture (it deliberately contains a scan, beaconing, and a DNS
tunneling query), then analyze it:

```bash
python scripts/make_sample_pcap.py samples/demo.pcap
python -m flowhound.cli analyze samples/demo.pcap
```

Analyze your own capture:

```bash
python -m flowhound.cli analyze my_capture.pcap --top 20
```

Show statistics only, without the detection phase:

```bash
python -m flowhound.cli analyze my_capture.pcap --no-detect
```

Capture live on an interface (requires root):

```bash
sudo python -m flowhound.cli analyze -i eth0 --timeout 30
```

### Sample output
============================================================
  FlowHound - capture summary

Flows : 67
Packets : 140
Volume : 15.1 KB

Protocols:
  TCP 64 flows 14.8 KB
  UDP 3 flows 386.0 B

============================================================
  Detections

[HIGH] Port scan: 10.0.0.66 -> 192.168.1.20
         10.0.0.66 contacted 50 distinct ports of 192.168.1.20 in 0.10 s. [...]

[HIGH] Beaconing: 192.168.1.15 -> 203.0.113.77:8080
         192.168.1.15 contacted 203.0.113.77:8080 12 times at a near-constant
         interval (~5.0 s, variation 0.0%). [...]

[HIGH] Suspected DNS tunneling: evil.example
         Abnormal DNS query "a9f3k2q7x1m8z4b6c0p5r3t7.tunnel.evil.example"
         (length 44, entropy 4.70 bits/char). [...]

---

## Tests

```bash
pytest -v
```

The tests cover the flow engine (5-tuple normalization, directional counting,
duration), parsing (TCP/UDP/DNS), and the three detectors. Continuous
integration (GitHub Actions) runs them on Python 3.10 through 3.12 on every
push.

---

## Known limitations

- No full TCP reassembly (retransmissions, out-of-order packets).
- No TLS decryption: only cleartext traffic is inspected at the application layer.
- Detection relies on threshold-based heuristics: great for learning and
  prototyping, but not calibrated for production (legitimate traffic can
  sometimes look like an anomaly, and vice versa).

These limitations are intentional: the goal is to understand and implement the
mechanisms, not to replace an industrial IDS.

---

## License MIT


