package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// ====================================================================
//  MARKER SCANNER
// ====================================================================

// compiledMarker pairs a catalog entry with a compiled regex marker.
type compiledMarker struct {
	entry CatalogEntry
	re    *regexp.Regexp
	raw   string
}

// buildMarkers compiles every marker in the catalog once. Markers that
// fail to compile as regex are matched as literal substrings instead.
func buildMarkers() []compiledMarker {
	var out []compiledMarker
	for _, e := range catalog {
		for _, m := range e.Markers {
			re, err := regexp.Compile("(?i)" + m)
			if err != nil {
				re = nil
			}
			out = append(out, compiledMarker{entry: e, re: re, raw: m})
		}
	}
	return out
}

// scanReader reads a stream line by line and matches catalog markers,
// producing one finding per (entry, line) hit. Deduplicated per entry/line.
func scanReader(name string, r io.Reader) []Finding {
	markers := buildMarkers()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	var findings []Finding
	at := map[string]int{} // entry ID → index in findings
	hits := map[string]int{}
	lineNo := 0
	for sc.Scan() {
		lineNo++
		text := sc.Text()
		low := strings.ToLower(text)
		for _, cm := range markers {
			hit := false
			if cm.re != nil {
				hit = cm.re.MatchString(text)
			} else {
				hit = strings.Contains(low, strings.ToLower(cm.raw))
			}
			if !hit {
				continue
			}
			if _, ok := at[cm.entry.ID]; ok {
				if hits[cm.entry.ID] < lineNo {
					hits[cm.entry.ID] = lineNo
					findings[at[cm.entry.ID]].Count++
				}
				continue
			}
			hits[cm.entry.ID] = lineNo
			ev := strings.TrimSpace(text)
			if len(ev) > 200 {
				ev = ev[:200] + "…"
			}
			// catalog markers are broad keywords — they add context, the
			// precise channel hints in scanIndicators carry the severity
			sev := "low"
			if sevRank[strings.ToLower(cm.entry.Severity)] < sevRank["low"] {
				sev = strings.ToLower(cm.entry.Severity)
			}
			at[cm.entry.ID] = len(findings)
			findings = append(findings, Finding{
				RuleID:    cm.entry.ID,
				Title:     cm.entry.Name,
				Severity:  sev,
				Score:     sevWeight[sev],
				Tactic:    cm.entry.Tactic,
				Technique: cm.entry.Technique,
				File:      name,
				Line:      lineNo,
				Evidence:  ev,
				Detail:    cm.entry.Summary,
				Detection: strings.Join(cm.entry.Detection, "; "),
				Refs:      cm.entry.Refs,
				Fprint:    fingerprint(cm.entry.ID, name),
				Count:     1,
			})
		}
	}
	for i := range findings {
		if findings[i].Count > 1 {
			findings[i].Detail += fmt.Sprintf(" (%d matching lines)", findings[i].Count)
		}
	}
	sortFindings(findings)
	return findings
}

// ====================================================================
//  SHANNON ENTROPY (used by several analyzers)
// ====================================================================

// shannonEntropy returns bits/byte entropy of a buffer (0..8).
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	var h float64
	n := float64(len(b))
	for _, f := range freq {
		if f == 0 {
			continue
		}
		p := float64(f) / n
		h -= p * math.Log2(p)
	}
	return h
}

// ====================================================================
//  INDICATOR SCAN — scripts, plans, command logs (catalog markers +
//  channel heuristics; complements the traffic engine)
// ====================================================================

var channelHints = []struct {
	re               *regexp.Regexp
	title, sev, tech string
}{
	{regexp.MustCompile(`(?i)\b(?:nslookup|dig|Resolve-DnsName)\b.*\$|\bTXT\b.*(?:exfil|chunk|base32|base64)`), "DNS channel tooling", "high", "T1048.003"},
	{regexp.MustCompile(`\b(?:curl|wget)\b.*\s(?:-T\s|--upload-file[\s=]|-F\s+\S+=@|--form\s+\S+=@|--data-binary\s+@|--post-file[\s=])|(?i)\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b.*-InFile\b`), "Command-line file upload", "high", "T1048"},
	{regexp.MustCompile(`(?i)\bping\b.*(?:-p\s+[0-9a-f]{8,}|-l\s+\d{3,}|-s\s+\d{3,})`), "Ping with custom payload / size", "medium", "T1048"},
	{regexp.MustCompile(`(?i)hooks\.slack\.com|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot`), "Chat webhook / bot API", "medium", "T1567.004"},
	{regexp.MustCompile(`(?i)\bs3://|aws\s+s3\s+cp|gsutil\s+cp|azcopy|rclone\s+(?:copy|sync)|mega(?:put|cmd)`), "Cloud storage sync tooling", "high", "T1567.002"},
	{regexp.MustCompile(`(?i)transfer\.sh|file\.io|gofile\.io|anonfiles|0x0\.st|bashupload|temp\.sh|catbox\.moe`), "Anonymous file-drop service", "high", "T1567.002"},
	{regexp.MustCompile(`\b(?:7z|7za|rar)\s+a\b.*\s-(?:p|hp)\S+|\bzip\b.*\s(?:-P\s|-e\s|--encrypt)|\bopenssl\s+(?:enc|aes-\S+)\b|\bgpg2?\b.*\s(?:-c|--symmetric)(?:\s|$)`), "Encrypted archive staging", "medium", "T1560.001"},
	{regexp.MustCompile(`\bsplit\s+(?:-b|--bytes)[\s=]|\bdd\b.*\bbs=\S+.*\bskip=|(?i)Get-Content\b.*-ReadCount`), "Data chunking", "medium", "T1030"},
	{regexp.MustCompile(`(?i)\bscp\b|\bsftp\b|\brsync\b.*::|\bftp\s+-n|\btftp\b.*\bput\b`), "File transfer over alternative protocol", "medium", "T1048"},
}

// scanIndicators scans a text input for exfil tooling and staging.
func scanIndicators(name string, data []byte) []Finding {
	fs := scanReader(name, bytes.NewReader(data))
	for i, ln := range strings.Split(string(data), "\n") {
		for _, h := range channelHints {
			if h.re.MatchString(ln) {
				ev := strings.TrimSpace(ln)
				if len(ev) > 160 {
					ev = ev[:160] + "…"
				}
				fs = append(fs, Finding{RuleID: "EXF-IND", Title: h.title, Severity: h.sev, Score: sevWeight[h.sev],
					Tactic: "Exfiltration", Technique: h.tech, File: name, Line: i + 1, Evidence: ev,
					Detail: "Exfiltration tooling / staging indicator.", Fprint: fingerprint(h.title, name, strconv.Itoa(i))})
			}
		}
	}
	// staging (archive / encrypt / split) followed by a transfer channel
	staged, sent := 0, 0
	for _, f := range fs {
		if f.RuleID != "EXF-IND" {
			continue
		}
		switch f.Technique {
		case "T1560.001", "T1030":
			staged++
		default:
			if f.Severity == "high" {
				sent++
			}
		}
	}
	if staged > 0 && sent > 0 {
		fs = append(fs, Finding{RuleID: "EXF-CHAIN", Title: "Staging → transfer chain", Severity: "critical",
			Score: sevWeight["critical"], Tactic: "Exfiltration", Technique: "T1041", File: name,
			Evidence: fmt.Sprintf("%d staging + %d transfer indicator(s)", staged, sent),
			Detail:   "Data is packed / encrypted / split and then sent out — the full exfiltration sequence.",
			Fprint:   fingerprint("chain", name)})
	}
	if h := shannonEntropy(data); h >= 7.5 && len(data) >= 4096 {
		fs = append(fs, Finding{RuleID: "EXF-ENT", Title: "Encrypted / compressed blob (possible staged loot)",
			Severity: "low", Score: sevWeight["low"], Tactic: "Collection", Technique: "T1560", File: name,
			Evidence: fmt.Sprintf("entropy %.2f bits/byte over %s", h, humanBytes(int64(len(data)))),
			Detail:   "Near-random content; check whether it belongs here.", Fprint: fingerprint("ent", name)})
	}
	sortFindings(fs)
	return fs
}
