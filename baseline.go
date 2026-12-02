package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

// ====================================================================
//  HOST BASELINE (--learn / --baseline)
// ====================================================================

type hostProfile struct {
	Egress   int64            `json:"egress_bytes"`
	Hours    float64          `json:"observed_hours"`
	PeakRate float64          `json:"peak_bytes_per_hour"`
	Dests    map[string]int64 `json:"destinations"`
	DNS      map[string]int   `json:"dns_domains,omitempty"`
}

type baselineFile struct {
	Tool     string                  `json:"tool"`
	Version  string                  `json:"version"`
	Updated  string                  `json:"updated"`
	Captures int                     `json:"captures"`
	Hosts    map[string]*hostProfile `json:"hosts"`
}

var learnPath, baselinePath string

// profileTraffic summarises what each internal client normally does: where
// it sends data (destination → bytes), how fast, and which DNS domains it uses.
func profileTraffic(td *trafficData, chans []*channel) map[string]*hostProfile {
	hours := math.Max(td.last.Sub(td.first).Hours(), 1) // flows without timestamps count as one hour
	out := map[string]*hostProfile{}
	get := func(h string) *hostProfile {
		p := out[h]
		if p == nil {
			p = &hostProfile{Hours: hours, Dests: map[string]int64{}, DNS: map[string]int{}}
			out[h] = p
		}
		return p
	}
	for _, c := range chans {
		p := get(c.client)
		p.Egress += c.out
		p.Dests[destLabel(c)] += c.out
	}
	for _, q := range td.dns {
		if base, _ := baseDomain(q.qname); base != "" && q.client != "" {
			get(q.client).DNS[base]++
		}
	}
	for _, p := range out {
		p.PeakRate = float64(p.Egress) / p.Hours
	}
	return out
}

func loadBaseline(path string) (*baselineFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bl baselineFile
	if err := json.Unmarshal(data, &bl); err != nil || bl.Tool != APPNAME {
		return nil, fmt.Errorf("%s: not an %s baseline", path, APPNAME)
	}
	if bl.Hosts == nil {
		bl.Hosts = map[string]*hostProfile{}
	}
	return &bl, nil
}

// learnBaseline merges this capture's profiles into path (created if absent).
func learnBaseline(path string, prof map[string]*hostProfile) (int, error) {
	bl := &baselineFile{Tool: APPNAME, Hosts: map[string]*hostProfile{}}
	if fileExists(path) {
		var err error
		if bl, err = loadBaseline(path); err != nil {
			return 0, err
		}
	}
	for h, p := range prof {
		o := bl.Hosts[h]
		if o == nil {
			bl.Hosts[h] = p
			continue
		}
		o.Egress += p.Egress
		o.Hours += p.Hours
		o.PeakRate = math.Max(o.PeakRate, p.PeakRate)
		if o.Dests == nil {
			o.Dests = map[string]int64{}
		}
		for d, n := range p.Dests {
			o.Dests[d] += n
		}
		if o.DNS == nil {
			o.DNS = map[string]int{}
		}
		for d, n := range p.DNS {
			o.DNS[d] += n
		}
	}
	bl.Version, bl.Updated = VERSION, time.Now().UTC().Format(time.RFC3339)
	bl.Captures++
	b, _ := json.MarshalIndent(bl, "", "  ")
	return len(bl.Hosts), os.WriteFile(path, append(b, '\n'), 0o600)
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// compareBaseline reports what a host does now that it never did while the
// baseline was learned: new destinations, new hosts, egress-rate spikes and
// heavy use of never-seen DNS domains.
func compareBaseline(bl *baselineFile, prof map[string]*hostProfile, src string) []Finding {
	var fs []Finding
	hosts := make([]string, 0, len(prof))
	for h := range prof {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	const newDestMin = 1 << 20
	for _, h := range hosts {
		cur, bp := prof[h], bl.Hosts[h]
		if bp == nil {
			if cur.Egress >= volMed {
				fs = append(fs, exFinding("EXF-BASE-NEWHOST", "Unprofiled host sending data", sevFor(cur.Egress), "T1041", src, h,
					fmt.Sprintf("%s sent %s to %d destination(s) but was never seen while the baseline was learned.",
						h, humanBytes(cur.Egress), len(cur.Dests)),
					"New egress-heavy hosts deserve an owner check before they become part of the baseline."))
			}
			continue
		}
		type nd struct {
			dest string
			n    int64
		}
		var news []nd
		for d, n := range cur.Dests {
			if _, ok := bp.Dests[d]; !ok && n >= newDestMin {
				news = append(news, nd{d, n})
			}
		}
		sort.Slice(news, func(i, j int) bool { return news[i].n > news[j].n })
		for i, x := range news {
			if i == 8 {
				fs = append(fs, exFinding("EXF-BASE-NEWDEST", "More new destinations", "low", "T1041", src, h,
					fmt.Sprintf("%d further never-seen destinations received ≥ 1 MB each.", len(news)-8), ""))
				break
			}
			fs = append(fs, exFinding("EXF-BASE-NEWDEST", "Upload to a never-seen destination", sevFor(x.n), "T1041", src,
				h+" → "+x.dest, fmt.Sprintf("%s uploaded to %s, a destination absent from %d learned destination(s).",
					humanBytes(x.n), x.dest, len(bp.Dests)),
				"Review first-time destinations that receive data; add sanctioned ones by re-learning."))
		}
		rate := float64(cur.Egress) / cur.Hours
		if ref := math.Max(bp.PeakRate, 1); cur.Egress >= volMed && rate > 3*ref {
			sev := "medium"
			if rate > 10*ref {
				sev = "high"
			}
			fs = append(fs, exFinding("EXF-BASE-VOLUME", "Egress far above this host's baseline", sev, "T1030", src, h,
				fmt.Sprintf("%s/h now vs a learned peak of %s/h (%.1f×); %s in total.",
					humanBytes(int64(rate)), humanBytes(int64(bp.PeakRate)), rate/ref, humanBytes(cur.Egress)),
				"Alert on per-host egress rate against its own history, not a global threshold."))
		}
		var nds []string
		for d, n := range cur.DNS {
			if bp.DNS[d] == 0 && n >= 100 {
				nds = append(nds, fmt.Sprintf("%s (%d)", d, n))
			}
		}
		sort.Strings(nds)
		if len(nds) > 0 {
			fs = append(fs, exFinding("EXF-BASE-DNS", "Heavy use of never-seen DNS domains", "low", "T1048.003", src, h,
				"queries: "+strings.Join(nds, ", "), "New domains with many lookups are where DNS tunnels start."))
		}
	}
	return fs
}
