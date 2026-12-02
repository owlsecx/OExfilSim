package main

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  TOP TALKERS + EGRESS TIMELINE
// ====================================================================

var (
	topN         = 10
	timelineBins = 48
	sparkRunes   = []rune("▁▂▃▄▅▆▇█")
)

type hostStat struct {
	Host     string  `json:"host"`
	Out      int64   `json:"bytes_out"`
	In       int64   `json:"bytes_in"`
	Peers    int     `json:"peers"`
	Sessions int     `json:"sessions"`
	Timeline []int64 `json:"timeline,omitempty"`
	peers    map[string]bool
}

// TrafficStats is the exportable traffic overview (JSON "traffic" key).
type TrafficStats struct {
	EgressBytes int64      `json:"egress_bytes"`
	Start       string     `json:"start,omitempty"`
	End         string     `json:"end,omitempty"`
	BinSeconds  float64    `json:"bin_seconds,omitempty"`
	Timeline    []int64    `json:"timeline,omitempty"`
	PeakAt      string     `json:"peak_at,omitempty"`
	PeakBytes   int64      `json:"peak_bytes,omitempty"`
	TopSources  []hostStat `json:"top_sources"`
	TopDests    []hostStat `json:"top_destinations"`
}

func destLabel(c *channel) string {
	n := c.name()
	if c.dport != 443 && c.dport != 80 || n == c.server {
		n += ":" + strconv.Itoa(c.dport)
	}
	return n
}

// buildStats aggregates egress per source host and per destination and
// spreads each session's bytes evenly over its lifetime into timeline bins.
func buildStats(td *trafficData, chans []*channel) *TrafficStats {
	st := &TrafficStats{TopSources: []hostStat{}, TopDests: []hostStat{}}
	span := td.last.Sub(td.first)
	bins := 0
	var width time.Duration
	if !td.first.IsZero() && span > 0 {
		bins = timelineBins
		width = span / time.Duration(bins)
		if width < time.Second {
			width = time.Second
			bins = int(span/width) + 1
		}
		st.Timeline = make([]int64, bins)
		st.BinSeconds = width.Seconds()
		st.Start, st.End = td.first.UTC().Format(time.RFC3339), td.last.UTC().Format(time.RFC3339)
	}
	idx := func(t time.Time) int {
		return max(0, min(bins-1, int(t.Sub(td.first)/width)))
	}
	spread := func(arr []int64, s session) {
		if bins == 0 || s.ts.IsZero() || s.out == 0 {
			return
		}
		end := s.end
		if end.Before(s.ts) {
			end = s.ts
		}
		a, b := idx(s.ts), idx(end)
		per := s.out / int64(b-a+1)
		for i := a; i <= b; i++ {
			arr[i] += per
		}
		arr[b] += s.out - per*int64(b-a+1)
	}
	srcs, dsts := map[string]*hostStat{}, map[string]*hostStat{}
	get := func(m map[string]*hostStat, k string) *hostStat {
		h := m[k]
		if h == nil {
			h = &hostStat{Host: k, peers: map[string]bool{}}
			if bins > 0 {
				h.Timeline = make([]int64, bins)
			}
			m[k] = h
		}
		return h
	}
	for _, c := range chans {
		dl := destLabel(c)
		s, d := get(srcs, c.client), get(dsts, dl)
		s.Out, s.In, s.Sessions = s.Out+c.out, s.In+c.in, s.Sessions+len(c.sessions)
		d.Out, d.In, d.Sessions = d.Out+c.out, d.In+c.in, d.Sessions+len(c.sessions)
		s.peers[dl], d.peers[c.client] = true, true
		st.EgressBytes += c.out
		for _, ss := range c.sessions {
			spread(st.Timeline, ss)
			spread(s.Timeline, ss)
			spread(d.Timeline, ss)
		}
	}
	rank := func(m map[string]*hostStat) []hostStat {
		var out []hostStat
		for _, h := range m {
			h.Peers = len(h.peers)
			out = append(out, *h)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Out != out[j].Out {
				return out[i].Out > out[j].Out
			}
			return out[i].Host < out[j].Host
		})
		if topN > 0 && len(out) > topN {
			out = out[:topN]
		}
		if out == nil {
			out = []hostStat{}
		}
		return out
	}
	st.TopSources, st.TopDests = rank(srcs), rank(dsts)
	for i, v := range st.Timeline {
		if v > st.PeakBytes {
			st.PeakBytes = v
			st.PeakAt = td.first.Add(time.Duration(i) * width).UTC().Format(time.RFC3339)
		}
	}
	return st
}

// sparkline draws zero bins as blanks so quiet periods (and beacon gaps)
// stay visible; resample folds the series to at most w cells.
func sparkline(v []int64, w int) string {
	if len(v) == 0 {
		return ""
	}
	if w > 0 && len(v) > w {
		f := make([]int64, w)
		for i, x := range v {
			f[i*w/len(v)] += x
		}
		v = f
	}
	var mx int64
	for _, x := range v {
		mx = max(mx, x)
	}
	var b strings.Builder
	for _, x := range v {
		switch {
		case x == 0 || mx == 0:
			b.WriteRune(' ')
		default:
			b.WriteRune(sparkRunes[min(len(sparkRunes)-1, int(float64(x)/float64(mx)*float64(len(sparkRunes)-1)+0.5))])
		}
	}
	return b.String()
}

func printStats(st *TrafficStats) {
	if st == nil {
		return
	}
	if len(st.Timeline) >= 2 && st.EgressBytes > 0 {
		fmt.Println()
		fmt.Println("  " + col("Egress timeline", CY+B) + col(fmt.Sprintf("  (%d × %s bins)", len(st.Timeline), humanDur(st.BinSeconds)), DIM))
		fmt.Println("  " + col("│", CY) + col(sparkline(st.Timeline, 0), CY) + col("│", CY))
		fmt.Println("  " + col(fmt.Sprintf("%s → %s · peak %s at %s", st.Start, st.End, humanBytes(st.PeakBytes), st.PeakAt), DIM))
	}
	hostTable := func(title, peers string, hs []hostStat) {
		if len(hs) == 0 {
			return
		}
		fmt.Println()
		fmt.Println("  " + col(title, CY+B))
		var rows [][]string
		for _, h := range hs {
			ratio := float64(h.Out) / math.Max(float64(h.In), 1)
			rows = append(rows, []string{trunc2(h.Host, 30), humanBytes(h.Out), humanBytes(h.In), fmt.Sprintf("%.1f", ratio),
				strconv.Itoa(h.Peers), strconv.Itoa(h.Sessions), col(sparkline(h.Timeline, 16), CY)})
		}
		table([]string{"HOST", "OUT", "IN", "OUT:IN", peers, "SESS", "ACTIVITY"}, rows)
	}
	hostTable("Top egress sources", "DESTS", st.TopSources)
	hostTable("Top egress destinations", "CLIENTS", st.TopDests)
}

func statsText(st *TrafficStats, md bool) string {
	if st == nil {
		return ""
	}
	var b strings.Builder
	h := func(s string) {
		if md {
			b.WriteString("\n## " + s + "\n\n")
		} else {
			b.WriteString("\n" + s + "\n" + strings.Repeat("-", len(s)) + "\n")
		}
	}
	h("Traffic overview")
	fmt.Fprintf(&b, "Egress: %s", humanBytes(st.EgressBytes))
	if len(st.Timeline) >= 2 && st.EgressBytes > 0 {
		fmt.Fprintf(&b, " · %s → %s · peak %s at %s\nTimeline (%s bins): %s",
			st.Start, st.End, humanBytes(st.PeakBytes), st.PeakAt, humanDur(st.BinSeconds), sparkline(st.Timeline, 0))
	}
	b.WriteString("\n")
	list := func(title string, hs []hostStat) {
		h(title)
		if md {
			b.WriteString("| Host | Out | In | Peers | Sessions |\n|---|---|---|---|---|\n")
		}
		for _, x := range hs {
			if md {
				fmt.Fprintf(&b, "| %s | %s | %s | %d | %d |\n", x.Host, humanBytes(x.Out), humanBytes(x.In), x.Peers, x.Sessions)
			} else {
				fmt.Fprintf(&b, "  %-32s out %-10s in %-10s peers %-4d sessions %d\n", x.Host, humanBytes(x.Out), humanBytes(x.In), x.Peers, x.Sessions)
			}
		}
	}
	list("Top egress sources", st.TopSources)
	list("Top egress destinations", st.TopDests)
	return b.String()
}
