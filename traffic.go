package main

import (
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---- detection ----

// exfilServices: destinations commonly abused as exfiltration sinks.
var exfilServices = []struct {
	suffix, label, tech string
	tiny                bool // normal use moves almost no data upstream (webhooks, pastes)
}{
	{"dropbox.com", "Dropbox", "T1567.002", false}, {"dropboxapi.com", "Dropbox API", "T1567.002", false},
	{"content.dropboxapi.com", "Dropbox upload", "T1567.002", false},
	{"mega.nz", "MEGA", "T1567.002", false}, {"mega.co.nz", "MEGA", "T1567.002", false}, {"mega.io", "MEGA", "T1567.002", false},
	{"transfer.sh", "transfer.sh", "T1567.002", false}, {"file.io", "file.io", "T1567.002", false},
	{"gofile.io", "GoFile", "T1567.002", false}, {"anonfiles.com", "AnonFiles", "T1567.002", false},
	{"wetransfer.com", "WeTransfer", "T1567.002", false}, {"sendspace.com", "SendSpace", "T1567.002", false},
	{"mediafire.com", "MediaFire", "T1567.002", false}, {"catbox.moe", "Catbox", "T1567.002", false},
	{"temp.sh", "temp.sh", "T1567.002", false}, {"oshi.at", "oshi.at", "T1567.002", false},
	{"bashupload.com", "bashupload", "T1567.002", false}, {"0x0.st", "0x0.st", "T1567.002", false},
	{"storage.googleapis.com", "Google Cloud Storage", "T1567.002", false}, {"drive.google.com", "Google Drive", "T1567.002", false},
	{"www.googleapis.com", "Google API upload", "T1567.002", false},
	{"s3.amazonaws.com", "Amazon S3", "T1567.002", false}, {"blob.core.windows.net", "Azure Blob", "T1567.002", false},
	{"onedrive.live.com", "OneDrive", "T1567.002", false}, {"1drv.ms", "OneDrive", "T1567.002", false},
	{"box.com", "Box", "T1567.002", false}, {"pcloud.com", "pCloud", "T1567.002", false},
	{"pastebin.com", "Pastebin", "T1567", true}, {"paste.ee", "paste.ee", "T1567", true}, {"ghostbin.com", "Ghostbin", "T1567", true},
	{"hastebin.com", "Hastebin", "T1567", true}, {"rentry.co", "Rentry", "T1567", true},
	{"api.telegram.org", "Telegram Bot API", "T1567", true}, {"discord.com", "Discord (webhook/API)", "T1567.004", true},
	{"discordapp.com", "Discord (webhook/API)", "T1567.004", true}, {"hooks.slack.com", "Slack webhook", "T1567.004", true},
	{"webhook.site", "webhook.site", "T1567.004", true}, {"pipedream.net", "Pipedream", "T1567.004", true},
	{"requestbin.net", "RequestBin", "T1567.004", true}, {"interact.sh", "Interactsh (OAST)", "T1567", true},
	{"oast.fun", "Interactsh (OAST)", "T1567", true}, {"burpcollaborator.net", "Burp Collaborator", "T1567", true},
	{"ngrok.io", "ngrok tunnel", "T1572", false}, {"ngrok-free.app", "ngrok tunnel", "T1572", false},
	{"trycloudflare.com", "Cloudflare quick tunnel", "T1572", false}, {"serveo.net", "serveo tunnel", "T1572", false},
	{"localhost.run", "localhost.run tunnel", "T1572", false}, {"github.com", "GitHub", "T1567.001", false},
	{"gitlab.com", "GitLab", "T1567.001", false},
}

// anonDrop: anonymous file-drop / tunnel services with no business identity.
var anonDrop = map[string]bool{"transfer.sh": true, "file.io": true, "GoFile": true, "AnonFiles": true, "0x0.st": true,
	"temp.sh": true, "oshi.at": true, "bashupload": true, "Catbox": true, "SendSpace": true, "ngrok tunnel": true,
	"Cloudflare quick tunnel": true, "serveo tunnel": true, "localhost.run tunnel": true}

func matchService(name string) (label, tech string, tiny, ok bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, s := range exfilServices {
		if name == s.suffix || strings.HasSuffix(name, "."+s.suffix) {
			return s.label, s.tech, s.tiny, true
		}
	}
	return "", "", false, false
}

var altProto = map[int]string{20: "FTP-data", 21: "FTP", 22: "SSH/SFTP/SCP", 69: "TFTP", 445: "SMB", 873: "rsync",
	139: "NetBIOS/SMB", 3389: "RDP", 5900: "VNC", 1194: "OpenVPN", 51820: "WireGuard", 6667: "IRC", 25: "SMTP", 587: "SMTP submission", 465: "SMTPS"}

var webPorts = map[int]bool{80: true, 443: true, 8080: true, 8443: true}

// channel aggregates every session between one client and one destination/port.
type channel struct {
	client, server string
	dport          int
	proto          string
	names          map[string]bool
	methods        map[string]int
	sessions       []session
	out, in        int64
}

func (c *channel) name() string {
	var ns []string
	for n := range c.names {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	if len(ns) == 0 {
		return c.server
	}
	return strings.Join(ns, ",")
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func meanCV(v []float64) (mean, cv float64) {
	if len(v) == 0 {
		return 0, 0
	}
	for _, x := range v {
		mean += x
	}
	mean /= float64(len(v))
	if mean == 0 {
		return 0, 0
	}
	var ss float64
	for _, x := range v {
		ss += (x - mean) * (x - mean)
	}
	return mean, math.Sqrt(ss/float64(len(v))) / mean
}

// periodicity: intervals between session starts and per-session sizes.
func periodicity(ss []session) (n int, ivMean, ivCV, szMean, szCV float64) {
	sort.Slice(ss, func(i, j int) bool { return ss[i].ts.Before(ss[j].ts) })
	var iv, sz []float64
	for i, s := range ss {
		sz = append(sz, float64(s.out))
		if i > 0 && !s.ts.IsZero() && !ss[i-1].ts.IsZero() {
			iv = append(iv, s.ts.Sub(ss[i-1].ts).Seconds())
		}
	}
	ivMean, ivCV = meanCV(iv)
	szMean, szCV = meanCV(sz)
	return len(ss), ivMean, ivCV, szMean, szCV
}

func sevFor(bytes int64) string {
	switch {
	case bytes >= volHigh:
		return "high"
	case bytes >= volMed:
		return "medium"
	}
	return "low"
}

func exFinding(id, title, sev, tech, src, ev, detail, detect string) Finding {
	return Finding{RuleID: id, Title: title, Severity: sev, Score: sevWeight[sev], Tactic: "Exfiltration",
		Technique: tech, File: src, Evidence: ev, Detail: detail, Detection: detect, Fprint: fingerprint(id, ev)}
}

// TrafficSummary is shown above the findings.
type TrafficSummary struct {
	Sources        []string
	Packets        int
	Sessions       int
	DNSQueries     int
	ICMPFlows      int
	Span           time.Duration
	EgressBytes    int64
	EgressChannels int
	Stats          *TrafficStats
	chans          []*channel
}

// AnalyzeTraffic runs every exfil detector over the loaded data.
func AnalyzeTraffic(td *trafficData) ([]Finding, TrafficSummary) {
	td.finalizeZeek()
	src := strings.Join(td.sources, ",")
	sum := TrafficSummary{Sources: td.sources, Packets: td.packets, Sessions: len(td.sessions),
		DNSQueries: len(td.dns), ICMPFlows: len(td.icmp)}
	if !td.first.IsZero() {
		sum.Span = td.last.Sub(td.first)
	}
	// is there any internal host at all? if not (lab / public capture), every
	// session counts as potential egress.
	anyInternal := false
	for _, s := range td.sessions {
		if isInternal(s.client) || isInternal(s.server) {
			anyInternal = true
			break
		}
	}
	egress := func(client, server string) bool {
		if !anyInternal {
			return true
		}
		return isInternal(client) && !isInternal(server)
	}
	chans := map[string]*channel{}
	var keys []string
	for _, s := range td.sessions {
		if !egress(s.client, s.server) {
			continue
		}
		k := s.client + "|" + s.server + "|" + strconv.Itoa(s.dport) + "|" + s.proto
		c := chans[k]
		if c == nil {
			c = &channel{client: s.client, server: s.server, dport: s.dport, proto: s.proto, names: map[string]bool{}, methods: map[string]int{}}
			chans[k] = c
			keys = append(keys, k)
		}
		if s.name != "" {
			c.names[s.name] = true
		}
		if s.method != "" {
			c.methods[s.method]++
		}
		c.sessions = append(c.sessions, s)
		c.out += s.out
		c.in += s.in
		sum.EgressBytes += s.out
	}
	sort.Strings(keys)
	sum.EgressChannels = len(keys)
	var fs []Finding
	for _, k := range keys {
		c := chans[k]
		fs = append(fs, channelFindings(c, src)...)
	}
	for _, k := range keys {
		sum.chans = append(sum.chans, chans[k])
	}
	sum.Stats = buildStats(td, sum.chans)
	fs = append(fs, dnsFindings(td.dns, src)...)
	fs = append(fs, icmpFindings(td.icmp, src, egress)...)
	sortFindings(fs)
	return fs, sum
}

func channelFindings(c *channel, src string) []Finding {
	var fs []Finding
	who := fmt.Sprintf("%s → %s:%d (%s)", c.client, c.name(), c.dport, c.proto)
	ratio := float64(c.out) / math.Max(float64(c.in), 1)
	stats := fmt.Sprintf("out %s · in %s · ratio %.1f:1 · %d session(s)", humanBytes(c.out), humanBytes(c.in), ratio, len(c.sessions))
	flagged := false
	// 0. encrypted DNS (DoH / DoT / DoQ)
	doh := false
	if f, ok := dohFinding(c, src, who, stats); ok {
		fs = append(fs, f)
		flagged, doh = true, true
	}
	// 1. known exfil sinks
	for n := range c.names {
		label, tech, tiny, ok := matchService(n)
		if !ok {
			continue
		}
		min := int64(1 << 20)
		if tiny {
			min = 64 << 10
		}
		if c.out < min {
			continue
		}
		sev := sevFor(c.out)
		if sev == "low" {
			sev = "medium"
		}
		if tiny && c.out >= 1<<20 || anonDrop[label] && c.out >= volMed {
			sev = "high"
		}
		fs = append(fs, exFinding("EXF-CLOUD", "Upload to "+label, sev, tech, src, who, stats+
			". "+label+" is a common exfiltration sink; verify the transfer was sanctioned.",
			"Alert on uploads to file-sharing / paste / webhook / tunnel services from servers and non-browser processes."))
		flagged = true
		break
	}
	// 2. alternative protocols to the Internet
	if p, ok := altProto[c.dport]; ok && c.out >= 1<<20 && ratio >= 2 {
		sev := sevFor(c.out)
		if sev == "low" {
			sev = "medium"
		}
		fs = append(fs, exFinding("EXF-ALTPROTO", "Bulk upload over "+p, sev, "T1048", src, who,
			stats+". Data leaving over a non-web protocol to an external host.",
			"Restrict outbound "+p+" to approved destinations; alert on large egress."))
		flagged = true
	}
	// 3. raw volume / upload-heavy
	if !flagged && c.out >= volMed && ratio >= 3 {
		tech := "T1041"
		if !webPorts[c.dport] {
			tech = "T1048"
		}
		fs = append(fs, exFinding("EXF-VOLUME", "Large upload to a single external host", sevFor(c.out), tech, src, who,
			stats+".", "Baseline per-host egress; alert when one destination receives an outsized share."))
		flagged = true
	}
	// 4. periodic chunked transfer (T1030 size limits / T1029 scheduled)
	n, ivMean, ivCV, szMean, szCV := periodicity(append([]session(nil), c.sessions...))
	chunked := n >= 8 && ivMean > 0 && ivCV <= 0.35 && szCV <= 0.35 && c.out >= 256<<10 && szMean >= 4096
	if chunked {
		sev := "medium"
		if c.out >= volMed {
			sev = "high"
		}
		fs = append(fs, exFinding("EXF-CHUNKED", "Periodic fixed-size uploads", sev, "T1030", src, who,
			fmt.Sprintf("%d uploads of ~%s every ~%.0fs (interval CV %.2f, size CV %.2f); total %s.",
				n, humanBytes(int64(szMean)), ivMean, ivCV, szCV, humanBytes(c.out)),
			"Chunked uploads at a fixed cadence evade per-flow volume limits — aggregate per destination over hours."))
	}
	// 4b. steady low-volume check-ins (C2 beaconing / trickle exfil)
	if !chunked {
		if f, ok := beaconFinding(c, src, who); ok {
			fs = append(fs, f)
		}
	}
	// 5. HTTP POST/PUT to a bare IP
	if c.methods["POST"]+c.methods["PUT"] > 0 && c.out >= 1<<20 {
		for n := range c.names {
			h := n
			if hh, _, err := net.SplitHostPort(n); err == nil {
				h = hh
			}
			if net.ParseIP(h) != nil {
				fs = append(fs, exFinding("EXF-HTTP-IP", "HTTP upload to a raw IP address", "medium", "T1041", src, who,
					stats+fmt.Sprintf(". %d POST/PUT request(s) with no DNS name.", c.methods["POST"]+c.methods["PUT"]),
					"Legitimate services are reached by name; block or alert on uploads to bare IPs."))
				break
			}
		}
	}
	// 6. TLS without SNI carrying data
	if !doh && c.dport == 443 && c.proto == "tcp" && len(c.names) == 0 && c.out >= 5<<20 && ratio >= 3 {
		fs = append(fs, exFinding("EXF-NOSNI", "Encrypted upload without SNI", "low", "T1573", src, who,
			stats+". No TLS server name was seen (custom TLS, ESNI/ECH or non-TLS on 443).",
			"Inspect port-443 sessions whose ClientHello lacks SNI."))
	}
	return fs
}

// LoadInput detects the input type (capture, Zeek, flow CSV) and parses it.
// ok=false means it is plain text for the indicator scanner.
func (td *trafficData) LoadInput(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	name := filepath.Base(path)
	if isCapture(data) {
		return true, td.ParseCapture(name, data)
	}
	text := string(data)
	if isZeek(text) {
		return true, td.ParseZeek(name, text)
	}
	if ok, err := td.ParseFlowCSV(name, data); ok || err != nil {
		return ok, err
	}
	return false, nil
}
