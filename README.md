<h1 align="center">🦉 OExfilSim</h1>

<p align="center"><b>Exfiltration Channel Detector &amp; Simulator</b><br/>
PCAP · Zeek · Flows · DNS/ICMP/Cloud · Beacons · Baseline · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OExfilSim/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only captures and networks you own or are
> authorised to assess. The simulator is an offline model; OExfilSim generates no
> traffic. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OExfilSim is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OExfilSim is an offline **data-exfiltration channel detector and simulator** written
in Go. It reads pcap / pcapng captures, Zeek `conn` / `dns` / `ssl` / `http` logs,
flow CSVs, or any script / command log, and flags exfiltration and C2 channels:
high-volume egress, DNS tunnelling, ICMP tunnelling, DNS-over-HTTPS that bypasses the
internal resolver, steady low-volume beacons, cloud and alternate-protocol channels,
and encoded or chunked transfers. It can learn each host's normal egress into a
baseline and flag deviations, maps findings to a built-in exfiltration technique
catalogue with MITRE ATT&CK coverage and Sigma-rule generation, and grades each
capture. The built-in **simulator is an offline model** — it predicts how a channel
would behave (chunking, timing, volume) for detection planning and writes a sample
pcap; **it never generates real traffic.** Reports export as `txt`, Markdown, JSON,
CSV or SARIF.

---

## 💭 Why I built this

Exfiltration is where an incident becomes a breach, and it hides in ordinary-looking
egress — a few long DNS labels, a too-regular HTTPS beacon, a host suddenly talking
to a destination it has never used. I wanted one offline tool that reads a capture or
a Zeek log and tells me *which channel looks like data leaving*, learns what normal
looks like for each host so it can flag what changed, and can model a channel offline
so I know what to hunt for — all without ever putting a packet on the wire. That is
OExfilSim.

— Khaled.s.Haddad

---

## ✨ Features

- **Many inputs, auto-detected** — pcap / pcapng, Zeek `conn` / `dns` / `ssl` / `http`
  logs (TSV or JSON, joined by uid), flow CSVs, or any script / command log
- **Channel detection** — high-volume egress, DNS and ICMP tunnelling, DNS-over-HTTPS
  bypass (`EXF-DOH`), steady beacons (`EXF-BEACON`), cloud and alternate-protocol
  channels, and encoded / chunked transfers
- **Host baselines** — learn each host's normal destinations, rate and DNS domains,
  then flag never-seen destinations, unprofiled hosts, egress spikes and heavy new domains
- **Technique catalogue** — a built-in exfiltration catalogue with search / filter,
  MITRE ATT&CK coverage matrix, Sigma-rule generation and a ranked detection plan
- **Offline simulator** — models `dns` / `icmp` / `https` / `cloud` / `ssh` channels
  (chunking, timing, volume) and writes a sample pcap; **no traffic is generated**
- **Posture grading** A+ to F, reports as `txt`, `md`, `json`, `csv` or `sarif`
- **Interactive menu** with an in-app help / how-to page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OExfilSim` from the
[v1.0 release](https://github.com/owlsecx/OExfilSim/releases/tag/v1.0):

```bash
chmod +x OExfilSim
./OExfilSim
```

**From source:**

```bash
git clone https://github.com/owlsecx/OExfilSim.git
cd OExfilSim
go build -o OExfilSim .
./OExfilSim
# or install it into your Go bin directory:
go install github.com/owlsecx/OExfilSim@latest
```

---

## 🚀 Usage

Run `OExfilSim` with no arguments for the interactive menu, or give it inputs. It
reads captures offline and never generates traffic:

```bash
# analyse a capture
OExfilSim capture.pcapng

# analyse Zeek logs (joined by uid)
OExfilSim conn.log dns.log ssl.log

# write a SARIF report for CI
OExfilSim capture.pcap --format sarif --output exfil.sarif

# learn a host baseline, then flag deviations on a later capture
OExfilSim monday.pcap --learn baseline.json
OExfilSim tuesday.pcap --baseline baseline.json

# model a DNS exfil channel offline (no traffic generated)
OExfilSim --sim dns --size 25MB --interval 2s

# browse the technique catalogue and generate Sigma rules
OExfilSim --list
OExfilSim --sigma

# see it work on a synthetic capture
OExfilSim --demo
```

Run `OExfilSim --help` for every flag.

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and usage
ui.go          terminal colours, banner, prompts, menu and tables
report.go      finding model, A+..F grading and txt/md/json/csv/sarif export
util.go        small string and formatting helpers
catalog.go     exfiltration technique catalogue and queries
scan.go        indicator markers and script/command-log scanning
mitre.go       ATT&CK coverage matrix and Sigma-rule generation
howto.go       how-to / legal sections
capture.go     pcap / pcapng reader and packet / protocol parsing
zeek.go        Zeek log and flow-CSV parsing
traffic.go     egress analysis, channel scoring and findings
dns.go         DNS / ICMP tunnelling detection
beacon.go      beacon-timing and DNS-over-HTTPS detection
stats.go       top-talker statistics and sparklines
baseline.go    host-baseline learning and deviation comparison
simulate.go    offline channel model and sample-pcap writer
analyze.go     analysis pipeline and report/sim printing
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    demo and built-in self-tests
```

---

## 🔍 Transparency

OExfilSim is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in, and it
generates no network traffic.** It uses only the Go standard library, reads the
captures and logs you give it, writes a report (or an offline sample pcap) only when
you ask, and the simulator is a model that never touches the wire. Verify it
yourself — read `traffic.go` and `simulate.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OExfilSim/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OExfilSim is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
