package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OExfilSim detects data exfiltration and C2 traffic in network evidence. It reads pcap / pcapng captures, Zeek logs (conn, dns, ssl, http), flow CSV exports and shell or PowerShell scripts. The format is detected automatically.",
	"It flags DNS tunnelling, ICMP payload exfil, uploads to cloud storage, DNS-over-HTTPS, odd protocols on odd ports, chunked uploads, regular C2 beacons and large outbound volume per host. Script and log text is checked for staging, compression, encryption and password-protected archives. Related findings are linked into a kill chain with a grade and MITRE ATT&CK mapping.",
	"It also has a channel simulator. It models an authorised exfil test (no traffic is sent) and shows which detections the test would trigger.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Start with [1] and give it one or more files, or try [4] to see a full example. [10] exports the last analysis. [H] opens this help, [0], q or a blank line quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Analyze traffic / logs: enter one or more paths separated by spaces, e.g. conn.log dns.log ssl.log, or capture.pcapng. Shows findings, the kill chain, top talkers and a grade."},
	{"2", "Host baseline: choose l (learn) or c (compare), a baseline file (blank = oexfil-baseline.json) and capture / Zeek / flow paths. Learn on a quiet, normal period; compare later to flag new destinations, new hosts, rate spikes and new heavy DNS domains."},
	{"3", "Channel simulator: choose a channel (dns, icmp, https, cloud, ssh), the data size (e.g. 5MB), bytes per request and the interval between requests (e.g. 1s, 30s). Shows how long the transfer takes and which detections it would trigger."},
	{"4", "Run demo: a synthetic capture containing seven exfil / C2 channels."},
	{"5", "Catalog browser: list, search or filter the 45 exfil techniques, or open one by ID to see markers, detection advice and MITRE IDs."},
	{"6", "Catalog statistics: entries by severity and category."},
	{"7", "ATT&CK coverage matrix: which tactics and techniques the catalog covers."},
	{"8", "MITRE technique index: the catalog grouped by technique ID."},
	{"9", "Detection rules (Sigma): generates Sigma-style rules from the catalog. Enter a path to save them (blank = only show)."},
	{"10", "Export: the last analysis, or the catalog if nothing was analysed yet. Choose txt, md, json, csv or sarif and an output file (blank = print to screen)."},
	{"11", "Self-test: parser and detector regression suite."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Zeek logs give the best results. Pass conn.log, dns.log and ssl.log together so findings can be correlated."},
	{"*", "Volume thresholds can be tuned with --vol-med and --vol-high (MB sent to one destination), see the next page."},
	{"*", "Use the simulator before a purple-team exercise to choose a speed that should (or should not) be detected."},
	{"*", "The legal notes and detection details are on page 3."},
}

func owlHelpCLI() {
	usage()
	pause()
	showHowto()
}
