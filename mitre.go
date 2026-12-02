package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ====================================================================
//  IOC EXTRACTOR + TIMELINE + FINDING MERGE UTILITIES
// ====================================================================

// ====================================================================
//  ATT&CK COVERAGE MATRIX
// ====================================================================

// attackCoverage prints a tactic x technique coverage matrix derived from
// the catalog, useful for detection-engineering gap analysis.
func attackCoverage() {
	clear()
	banner()
	sectionHeader("ATT&CK Coverage Matrix")
	byTactic := map[string][]string{}
	techSeverity := map[string]string{}
	for _, e := range catalog {
		tac := e.Tactic
		if tac == "" {
			tac = "(unmapped)"
		}
		byTactic[tac] = append(byTactic[tac], e.Technique)
		if sevRank[strings.ToLower(e.Severity)] > sevRank[strings.ToLower(techSeverity[e.Technique])] {
			techSeverity[e.Technique] = e.Severity
		}
	}
	var tacs []string
	for k := range byTactic {
		tacs = append(tacs, k)
	}
	sort.Strings(tacs)
	rows := [][]string{}
	for _, tac := range tacs {
		uniq := uniqueSorted(byTactic[tac])
		rows = append(rows, []string{trunc(tac, 34), strconv.Itoa(len(byTactic[tac])), strconv.Itoa(len(uniq)), trunc(strings.Join(uniq, ","), 40)})
	}
	table([]string{"TACTIC", "ENTRIES", "TECHNIQUES", "IDS"}, rows)
	fmt.Println()
	info(fmt.Sprintf("%d distinct techniques across %d tactics.", len(techSeverity), len(tacs)))
}

// uniqueSorted returns a deduplicated, sorted copy of a string slice.
func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// attackCoverageText returns the coverage matrix as plain text (CLI).
func attackCoverageText() string {
	byTactic := map[string]int{}
	byTech := map[string]bool{}
	for _, e := range catalog {
		tac := e.Tactic
		if tac == "" {
			tac = "(unmapped)"
		}
		byTactic[tac]++
		byTech[e.Technique] = true
	}
	var b strings.Builder
	b.WriteString(APPNAME + " ATT&CK coverage: " + strconv.Itoa(len(byTech)) + " techniques\n")
	var tacs []string
	for k := range byTactic {
		tacs = append(tacs, k)
	}
	sort.Strings(tacs)
	for _, tac := range tacs {
		b.WriteString(fmt.Sprintf("  %-40s %d\n", tac, byTactic[tac]))
	}
	return b.String()
}

// ====================================================================
//  SIGMA-STYLE DETECTION RULE GENERATOR
// ====================================================================

// yamlEscape quotes a string for a simple inline YAML scalar.
func yamlEscape(s string) string {
	if s == "" {
		return "''"
	}
	if strings.ContainsAny(s, ":#{}[],&*?|<>=!%@") || strings.Contains(s, "\\") || strings.Contains(s, "\"") || strings.Contains(s, "'") {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return s
}

// generateSigma turns catalog entries into Sigma-like detection rules.
// The output is a best-effort Sigma skeleton for blue-team use; markers
// become CommandLine regex conditions. It is a generator, not a validator.
func generateSigma() string {
	var b strings.Builder
	for _, e := range catalog {
		if len(e.Markers) == 0 {
			continue
		}
		b.WriteString("title: " + yamlEscape(APPNAME+" - "+e.Name) + "\n")
		b.WriteString("id: " + fingerprint("sigma", APPNAME, e.ID) + "\n")
		b.WriteString("status: experimental\n")
		b.WriteString("description: " + yamlEscape(e.Summary) + "\n")
		b.WriteString("references:\n")
		for _, r := range e.Refs {
			b.WriteString("  - " + yamlEscape(r) + "\n")
		}
		b.WriteString("author: khaled.s.haddad (owlsec.org)\n")
		b.WriteString("tags:\n")
		b.WriteString("  - attack." + tacticTag(e.Tactic) + "\n")
		if e.Technique != "" {
			b.WriteString("  - attack." + strings.ToLower(e.Technique) + "\n")
		}
		b.WriteString("logsource:\n")
		b.WriteString("  category: process_creation\n")
		b.WriteString("  product: " + yamlEscape(e.Platform) + "\n")
		b.WriteString("detection:\n")
		b.WriteString("  selection:\n")
		b.WriteString("    CommandLine|re:\n")
		for _, m := range e.Markers {
			b.WriteString("      - " + yamlEscape(m) + "\n")
		}
		b.WriteString("  condition: selection\n")
		b.WriteString("level: " + sigmaLevel(e.Severity) + "\n")
		b.WriteString("---\n")
	}
	return b.String()
}

var tacticIDs = map[string]string{"TA0001": "initial_access", "TA0002": "execution", "TA0003": "persistence",
	"TA0004": "privilege_escalation", "TA0005": "defense_evasion", "TA0006": "credential_access", "TA0007": "discovery",
	"TA0008": "lateral_movement", "TA0009": "collection", "TA0010": "exfiltration", "TA0011": "command_and_control",
	"TA0040": "impact", "TA0042": "resource_development", "TA0043": "reconnaissance"}

// tacticTag turns "TA0010" or "Command and Control" into a Sigma tactic tag.
func tacticTag(t string) string {
	if n, ok := tacticIDs[strings.ToUpper(strings.TrimSpace(t))]; ok {
		return n
	}
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(t), " ", "_"))
}

func sigmaLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "informational"
	}
}

// menuSigma shows generated Sigma rules and offers to export them.
func menuSigma() {
	clear()
	banner()
	sectionHeader("Detection Rules (Sigma-Style)")
	rules := generateSigma()
	count := strings.Count(rules, "---\n")
	info(fmt.Sprintf("Generated %d Sigma-style rule(s) from the catalog markers.", count))
	preview := rules
	if len(preview) > 1400 {
		preview = preview[:1400] + "\n... (truncated preview) ..."
	}
	fmt.Println(col(preview, GY))
	fmt.Println()
	if out := prompt("export to file? (path or blank)"); out != "" {
		if err := os.WriteFile(out, []byte(rules), 0644); err != nil {
			errMsg(err.Error())
		} else {
			okMsg("Wrote Sigma rules to " + out)
		}
	}
	pause()
}

// ====================================================================
//  TOOL-SPECIFIC EXTRA ENGINE
// ====================================================================

func menuShowMitre() {
	clear()
	banner()
	sectionHeader("MITRE Technique Index")
	by := map[string][]CatalogEntry{}
	for _, e := range catalog {
		by[e.Technique] = append(by[e.Technique], e)
	}
	var keys []string
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := [][]string{}
	for _, k := range keys {
		rows = append(rows, []string{k, strconv.Itoa(len(by[k])), trunc(by[k][0].Name, 40), by[k][0].Severity})
	}
	table([]string{"TECHNIQUE", "N", "EXAMPLE", "SEV"}, rows)
	pause()
}
