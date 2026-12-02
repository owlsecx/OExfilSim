package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  DOMAIN MODEL
// ====================================================================

// CatalogEntry is a single technique / binary / mechanism / channel
// record in this tool's knowledge base. It is the unit that powers
// the catalog browser, the marker scanner, the planner and exports.
type CatalogEntry struct {
	ID        string
	Name      string
	Category  string
	Platform  string
	Tactic    string
	Technique string
	Severity  string
	Summary   string
	Detail    string
	Commands  []string
	Markers   []string
	Detection []string
	Refs      []string
	Tags      []string
}

// Finding is a single observation produced by scanning an input, by a
// planner, or by a configuration audit. Findings carry MITRE mapping,
// severity and evidence and feed every export format.
type Finding struct {
	RuleID    string   `json:"ruleId"`
	Title     string   `json:"title"`
	Severity  string   `json:"severity"`
	Score     int      `json:"score"`
	Tactic    string   `json:"tactic"`
	Technique string   `json:"technique"`
	File      string   `json:"file,omitempty"`
	Line      int      `json:"line,omitempty"`
	Evidence  string   `json:"evidence,omitempty"`
	Detail    string   `json:"detail,omitempty"`
	Detection string   `json:"detection,omitempty"`
	Refs      []string `json:"refs,omitempty"`
	Fprint    string   `json:"fingerprint"`
	Count     int      `json:"count,omitempty"`
}

// Report bundles a full analysis run for export and grading.
type Report struct {
	Tool       string        `json:"tool"`
	Version    string        `json:"version"`
	Tagline    string        `json:"tagline"`
	Generated  string        `json:"generated"`
	Target     string        `json:"target,omitempty"`
	Mode       string        `json:"mode"`
	Findings   []Finding     `json:"findings"`
	Grade      string        `json:"grade"`
	Score      int           `json:"score"`
	Summary    string        `json:"summary"`
	MitrePrime string        `json:"mitrePrimary"`
	Traffic    *TrafficStats `json:"traffic,omitempty"`
}

// severity ordering / weights
var sevRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

var sevWeight = map[string]int{"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 1}

func sevColor(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return R + B
	case "high":
		return R
	case "medium":
		return YLW
	case "low":
		return GRN
	default:
		return GY
	}
}

func fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:])[:16]
}

// severityCounts tallies findings by severity.
func severityCounts(fs []Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[strings.ToLower(f.Severity)]++
	}
	return m
}

// ====================================================================
//  GRADING ENGINE
// ====================================================================

// gradeFor converts an accumulated risk score into an A+..F grade.
func gradeFor(score int) string {
	switch {
	case score <= 0:
		return "A+"
	case score < 10:
		return "A"
	case score < 25:
		return "B"
	case score < 50:
		return "C"
	case score < 90:
		return "D"
	case score < 150:
		return "E"
	default:
		return "F"
	}
}

// scoreFindings sums weighted severities into a single risk score.
func scoreFindings(fs []Finding) int {
	total := 0
	for _, f := range fs {
		w := sevWeight[strings.ToLower(f.Severity)]
		if w == 0 {
			w = 3
		}
		total += w
	}
	return total
}

// gradeExplain returns a short human explanation of a grade.
func gradeExplain(g string) string {
	switch g {
	case "A+":
		return "No material exposure observed in this analysis."
	case "A":
		return "Minimal exposure; only low-impact items present."
	case "B":
		return "Minor exposure; review flagged items at leisure."
	case "C":
		return "Moderate exposure; remediation recommended."
	case "D":
		return "Significant exposure; prioritise remediation."
	case "E":
		return "Severe exposure; urgent remediation required."
	default:
		return "Critical exposure; treat as actively exploitable."
	}
}

// sortFindings orders findings by severity (desc) then file/line.
func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[strings.ToLower(fs[i].Severity)], sevRank[strings.ToLower(fs[j].Severity)]
		if ri != rj {
			return ri > rj
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		return fs[i].Line < fs[j].Line
	})
}

// ====================================================================
//  COMMON DECODERS (deobfuscation helpers reused by tools)
// ====================================================================

// ====================================================================
//  REPORT BUILD + GRADING
// ====================================================================

func buildReport(mode, target string, fs []Finding) Report {
	sortFindings(fs)
	score := scoreFindings(fs)
	g := gradeFor(score)
	sc := severityCounts(fs)
	summary := fmt.Sprintf("%d finding(s): %d critical, %d high, %d medium, %d low, %d info.",
		len(fs), sc["critical"], sc["high"], sc["medium"], sc["low"], sc["info"])
	return Report{
		Tool:       APPNAME,
		Version:    VERSION,
		Tagline:    TAGLINE,
		Generated:  time.Now().Format(time.RFC3339),
		Target:     target,
		Mode:       mode,
		Findings:   fs,
		Grade:      g,
		Score:      score,
		Summary:    summary,
		MitrePrime: PRIMARY_MITRE,
	}
}

// ====================================================================
//  EXPORT ENGINE  (txt / md / json / csv / sarif)
// ====================================================================

func exportTXT(r Report) string {
	var b strings.Builder
	b.WriteString("OWL " + r.Tool + " — " + r.Tagline + "\n")
	b.WriteString("Version " + r.Version + "   Generated " + r.Generated + "\n")
	b.WriteString("Author khaled.s.haddad   owlsec.org\n")
	b.WriteString(strings.Repeat("=", 72) + "\n")
	if r.Target != "" {
		b.WriteString("Target : " + r.Target + "\n")
	}
	b.WriteString("Mode   : " + r.Mode + "\n")
	b.WriteString("Primary MITRE : " + r.MitrePrime + "\n")
	b.WriteString("Grade  : " + r.Grade + " (score " + strconv.Itoa(r.Score) + ") — " + gradeExplain(r.Grade) + "\n")
	b.WriteString("Summary: " + r.Summary + "\n")
	b.WriteString(strings.Repeat("-", 72) + "\n\n")
	for i, f := range r.Findings {
		b.WriteString(fmt.Sprintf("[%d] %s  (%s)\n", i+1, f.Title, strings.ToUpper(f.Severity)))
		b.WriteString("    Rule      : " + f.RuleID + "\n")
		b.WriteString("    MITRE     : " + f.Technique + "  " + f.Tactic + "\n")
		if f.File != "" {
			b.WriteString(fmt.Sprintf("    Location  : %s:%d\n", f.File, f.Line))
		}
		if f.Evidence != "" {
			b.WriteString("    Evidence  : " + f.Evidence + "\n")
		}
		if f.Detail != "" {
			b.WriteString("    Detail    : " + f.Detail + "\n")
		}
		if f.Detection != "" {
			b.WriteString("    Detection : " + f.Detection + "\n")
		}
		if len(f.Refs) > 0 {
			b.WriteString("    Refs      : " + strings.Join(f.Refs, ", ") + "\n")
		}
		b.WriteString("    Fingerprint: " + f.Fprint + "\n\n")
	}
	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
	}
	b.WriteString(statsText(r.Traffic, false))
	return b.String()
}

func exportMD(r Report) string {
	var b strings.Builder
	b.WriteString("# OWL " + r.Tool + "\n\n")
	b.WriteString("*" + r.Tagline + "*\n\n")
	b.WriteString("| Field | Value |\n|---|---|\n")
	b.WriteString("| Version | " + r.Version + " |\n")
	b.WriteString("| Generated | " + r.Generated + " |\n")
	if r.Target != "" {
		b.WriteString("| Target | " + r.Target + " |\n")
	}
	b.WriteString("| Mode | " + r.Mode + " |\n")
	b.WriteString("| Primary MITRE | " + r.MitrePrime + " |\n")
	b.WriteString("| Grade | **" + r.Grade + "** (score " + strconv.Itoa(r.Score) + ") |\n")
	b.WriteString("| Summary | " + r.Summary + " |\n\n")
	b.WriteString(strings.TrimPrefix(statsText(r.Traffic, true), "\n"))
	b.WriteString("\n## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("_No findings._\n")
		return b.String()
	}
	b.WriteString("| # | Severity | Title | MITRE | Location | Evidence |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for i, f := range r.Findings {
		loc := ""
		if f.File != "" {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		ev := strings.ReplaceAll(f.Evidence, "|", "\\|")
		if len(ev) > 60 {
			ev = ev[:60] + "…"
		}
		b.WriteString(fmt.Sprintf("| %d | %s | %s | %s | %s | %s |\n", i+1, strings.ToUpper(f.Severity), f.Title, f.Technique, loc, ev))
	}
	b.WriteString("\n### Detail\n\n")
	for i, f := range r.Findings {
		b.WriteString(fmt.Sprintf("#### %d. %s (%s)\n\n", i+1, f.Title, strings.ToUpper(f.Severity)))
		b.WriteString("- Rule: `" + f.RuleID + "`\n")
		b.WriteString("- MITRE: " + f.Technique + " / " + f.Tactic + "\n")
		if f.Detail != "" {
			b.WriteString("- Detail: " + f.Detail + "\n")
		}
		if f.Detection != "" {
			b.WriteString("- Detection: " + f.Detection + "\n")
		}
		if len(f.Refs) > 0 {
			b.WriteString("- Refs: " + strings.Join(f.Refs, ", ") + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func exportJSON(r Report) string {
	buf, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(buf)
}

func exportCSV(r Report) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"index", "severity", "score", "ruleId", "title", "tactic", "technique", "file", "line", "evidence", "detection", "fingerprint"})
	for i, f := range r.Findings {
		w.Write([]string{
			strconv.Itoa(i + 1), f.Severity, strconv.Itoa(f.Score), f.RuleID, f.Title,
			f.Tactic, f.Technique, f.File, strconv.Itoa(f.Line), f.Evidence, f.Detection, f.Fprint,
		})
	}
	w.Flush()
	return buf.String()
}

// SARIF 2.1.0 structures (minimal, valid)
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifText         `json:"shortDescription"`
	FullDescription  sarifText         `json:"fullDescription"`
	HelpURI          string            `json:"helpUri,omitempty"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string            `json:"ruleId"`
	Level     string            `json:"level"`
	Message   sarifText         `json:"message"`
	Locations []sarifLocation   `json:"locations,omitempty"`
	Fprints   map[string]string `json:"fingerprints,omitempty"`
	Props     map[string]string `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func exportSARIF(r Report) string {
	ruleSet := map[string]sarifRule{}
	var results []sarifResult
	for _, f := range r.Findings {
		if _, ok := ruleSet[f.RuleID]; !ok {
			ruleSet[f.RuleID] = sarifRule{
				ID:               f.RuleID,
				Name:             f.Title,
				ShortDescription: sarifText{Text: f.Title},
				FullDescription:  sarifText{Text: f.Detail},
				HelpURI:          "https://owlsec.org/" + strings.ToLower(APPNAME),
				Properties:       map[string]string{"tactic": f.Tactic, "technique": f.Technique, "severity": f.Severity},
			}
		}
		res := sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifText{Text: f.Title + ": " + f.Detail},
			Fprints: map[string]string{"owl/v1": f.Fprint},
			Props:   map[string]string{"severity": f.Severity, "technique": f.Technique},
		}
		if f.File != "" {
			reg := &sarifRegion{StartLine: f.Line}
			if f.Line <= 0 {
				reg = nil
			}
			res.Locations = []sarifLocation{{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: f.File}, Region: reg}}}
		}
		results = append(results, res)
	}
	var rules []sarifRule
	for _, v := range ruleSet {
		rules = append(rules, v)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "OWL-" + APPNAME,
				Version:        VERSION,
				InformationURI: "https://owlsec.org",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	buf, _ := json.MarshalIndent(log, "", "  ")
	return string(buf)
}

// renderReport selects a format.
func renderReport(r Report, format string) string {
	switch strings.ToLower(format) {
	case "md", "markdown":
		return exportMD(r)
	case "json":
		return exportJSON(r)
	case "csv":
		return exportCSV(r)
	case "sarif":
		return exportSARIF(r)
	default:
		return exportTXT(r)
	}
}

// writeOut writes rendered output to a file or stdout.
func writeOut(content, path string) error {
	if path == "" {
		fmt.Print(content)
		if !strings.HasSuffix(content, "\n") {
			fmt.Println()
		}
		return nil
	}
	return os.WriteFile(path, []byte(content), 0644)
}

// ====================================================================
//  GENERIC PLANNER (catalog -> prioritized action plan)
// ====================================================================

func gradeLineOut(rep Report) {
	fmt.Println("  " + col("Grade : ", CY+B) + col(rep.Grade, sevColorForGrade(rep.Grade)+B) + col("  score "+strconv.Itoa(rep.Score), GY))
	fmt.Println("  " + col(gradeExplain(rep.Grade), GY))
	fmt.Println("  " + col(rep.Summary, W))
}

func sevColorForGrade(g string) string {
	switch g {
	case "A+", "A":
		return GRN
	case "B", "C":
		return YLW
	default:
		return R
	}
}

func filterMinSev(fs []Finding, min string) []Finding {
	out := []Finding{}
	for _, f := range fs {
		if sevRank[strings.ToLower(f.Severity)] >= sevRank[strings.ToLower(min)] {
			out = append(out, f)
		}
	}
	return out
}

func sevLabel(s string) string { return col(strings.ToUpper(s), sevColor(s)) }
