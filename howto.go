package main

import (
	"fmt"
	"strings"
)

// ====================================================================
//  HOW TO USE SCREEN  (mandatory — menu item + --howto flag)
// ====================================================================

type HowtoSection struct {
	Title string
	Lines []string
}

var howtoSections = []HowtoSection{
	{Title: "LEGAL & ETHICAL WARNING", Lines: []string{
		"OExfilSim is for AUTHORIZED security testing, detection engineering and education ONLY.",
		"Use it exclusively on systems, files and logs you own or are explicitly permitted",
		"in writing to assess. Unauthorized use of the techniques catalogued here may be a crime.",
		"This tool is an OFFLINE analyzer / planner / catalog: it does NOT launch live attacks",
		"against third-party systems. You are solely responsible for staying in scope.",
	}},
	{Title: "HOW TO USE", Lines: []string{
		"1. Capture or export authorised traffic: pcap/pcapng, Zeek conn/dns/ssl/http logs, or a flow CSV.",
		"2. Run: OExfilSim capture.pcapng   (several Zeek logs at once are joined by uid)",
		"3. Review findings: DNS / ICMP channels, cloud & paste drops, alt-protocol bulk egress, chunking.",
		"4. Scripts and command logs get an indicator scan (staging + transfer tooling).",
		"5. Plan a purple-team test with the Channel simulator to see which rules would fire, and when.",
		"6. Export txt|md|json|csv|sarif; generate Sigma from the catalog with --sigma.",
	}},
	{Title: "REQUIREMENTS", Lines: []string{
		"- Offline analyzer; Go stdlib only; captures are read, never replayed.",
		"- The simulator is a mathematical model — it generates no traffic.",
		"- Authorized testing only; written permission required.",
	}},
	{Title: "DETECTION NOTES", Lines: []string{
		"Byte counts come from IP length fields, so snaplen-truncated captures still measure volume.",
		"Egress = internal client → external server (RFC1918/ULA/CGNAT are internal).",
		"Thresholds: --vol-med / --vol-high per destination; ICMP ≥ 4 KB of non-ping payload;",
		"DNS ≥ 20 unique subdomains, mean ≥ 18 chars, entropy ≥ 3.5 under one domain.",
		"Beacons: ≥ 10 sessions, ≥ 70% of gaps within ±20% of the median, ≤ 16 KB out / 32 KB in each.",
		"DoH/DoT: port 853, or 443 to known resolvers (SNI or anycast IP); HIGH when ≥ 1 MB goes up.",
		"Baselines: --learn merges captures per host; --baseline flags ≥ 1 MB to new destinations,",
		"unprofiled hosts ≥ --vol-med, and egress rates > 3× (HIGH > 10×) the learned peak.",
	}},
}

// showHowto renders the HOW TO USE screen with the cyan UI.
func showHowto() {
	clear()
	banner()
	sectionHeader("How to use — " + APPNAME)
	for _, s := range howtoSections {
		fmt.Println()
		fmt.Println("  " + col("▸ "+s.Title, CY+B))
		for _, ln := range s.Lines {
			if ln == "" {
				fmt.Println()
				continue
			}
			fmt.Println("    " + col(ln, W))
		}
	}
	line(64)
	fmt.Println("  " + col("Primary MITRE mapping: ", DIM) + col(PRIMARY_MITRE, R))
	fmt.Println("  " + col("Authorized testing only — see LEGAL & ETHICAL WARNING above.", GY))
}

// howtoText returns the HOW TO USE content as plain text (for --howto).
func howtoText() string {
	var b strings.Builder
	b.WriteString("OWL " + APPNAME + " — HOW TO USE\n")
	b.WriteString(TAGLINE + "\n")
	b.WriteString(strings.Repeat("=", 72) + "\n")
	for _, s := range howtoSections {
		b.WriteString("\n## " + s.Title + "\n")
		for _, ln := range s.Lines {
			b.WriteString("  " + ln + "\n")
		}
	}
	b.WriteString("\nPrimary MITRE mapping: " + PRIMARY_MITRE + "\n")
	return b.String()
}
