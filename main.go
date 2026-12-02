// OExfilSim — Exfiltration channel detector + offline channel simulator.
// Author: khaled.s.haddad   Website: owlsec.org   Language: Go (stdlib only)
// Finds data exfiltration in packet captures (pcap/pcapng), Zeek logs and
// flow exports: DNS tunnelling, ICMP payload channels, uploads to file-drop /
// paste / webhook / tunnel services, bulk egress over alternative protocols,
// periodic chunked transfers. Scans scripts for staging + transfer tooling,
// and models (offline — nothing is sent) which detections a planned exfil
// test would trip. MITRE ATT&CK TA0010 (Exfiltration).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

const APPNAME = "OExfilSim"

const SUITE = "Owl Exfil Suite"

const TAGLINE = "Exfiltration Channel Detector & Simulator"

const SUBLINE = "PCAP · Zeek · Flows · DNS/DoH · Beacons · Baselines · Top Talkers · Sim"

const VERSION = "1.1"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

const PRIMARY_MITRE = "TA0010"

// ====================================================================
//  INTERACTIVE TUI
// ====================================================================

var lastAnalysis *analysis

// ====================================================================
//  CLI
// ====================================================================

func usage() {
	banner()
	fmt.Print(`USAGE:
  OExfilSim [flags] [INPUT ...]

  INPUT is auto-detected: pcap / pcapng, Zeek conn/dns/ssl/http logs (TSV or
  JSON; pass several and they are joined by uid), a flow CSV (src,dst,
  dst_port,bytes_out,bytes_in,… aliases accepted) or any script / command
  log (indicator scan). With no input the interactive TUI starts.

DETECTION:
  --vol-med MB       Per-destination egress for MEDIUM (default 10)
  --vol-high MB      Per-destination egress for HIGH   (default 50)
  --min-sev SEV      Hide findings below SEV (info|low|medium|high|critical)
  --top N            Rows in the top-talker tables (default 10)
  Rules include EXF-BEACON (steady low-volume check-ins) and EXF-DOH
  (DNS-over-HTTPS / TLS / QUIC that bypasses the internal resolver).

HOST BASELINE:
  --learn FILE       Record each host's normal egress (destinations, rate,
                     DNS domains) into FILE; repeat runs merge more captures
  --baseline FILE    Flag deviations: never-seen destinations, unprofiled
                     hosts, egress-rate spikes, heavy new DNS domains

SIMULATOR (offline model — no traffic is generated):
  --sim CHANNEL      dns | icmp | https | cloud | ssh
  --size SIZE        Data to move, e.g. 25MB   (default 5MB)
  --chunk BYTES      Bytes per request         (default per channel)
  --interval DUR     Gap between requests      (default 1s)

CATALOG:
  --list | --search Q | --category C | --platform P | --id ID
  --sigma            Sigma rules from catalog markers
  --coverage         ATT&CK coverage matrix
  --stats            Catalog statistics
  --plan             Catalog-ranked detection plan

OUTPUT:
  --format FMT       txt | md | json | csv | sarif
  --output FILE      Write the report to FILE
  --demo             Analyse a synthetic capture + staging script
  --selftest         Run the regression suite
  --howto            Usage, legal notes and navigation
  --no-color         Disable colours
  --version          Print version

EXIT CODES:
  0 nothing HIGH or above · 1 error · 3 HIGH/CRITICAL exfil indicators

EXAMPLES:
  OExfilSim capture.pcapng
  OExfilSim conn.log dns.log ssl.log --format sarif --output exfil.sarif
  OExfilSim flows.csv --vol-med 5 --vol-high 25
  OExfilSim --sim dns --size 50MB --chunk 120 --interval 500ms
  OExfilSim --learn net.baseline.json mon.pcapng tue.pcapng     # quiet week
  OExfilSim --baseline net.baseline.json today.pcapng
`)
}

// parseInterleaved lets flags appear before or after positional inputs.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func main() {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.Usage = usage
	var (
		fVersion  = fs.Bool("version", false, "")
		fHowto    = fs.Bool("howto", false, "")
		fDemo     = fs.Bool("demo", false, "")
		fSelf     = fs.Bool("selftest", false, "")
		fList     = fs.Bool("list", false, "")
		fStats    = fs.Bool("stats", false, "")
		fPlan     = fs.Bool("plan", false, "")
		fSigma    = fs.Bool("sigma", false, "")
		fCover    = fs.Bool("coverage", false, "")
		fSearch   = fs.String("search", "", "")
		fCat      = fs.String("category", "", "")
		fPlat     = fs.String("platform", "", "")
		fID       = fs.String("id", "", "")
		fScan     = fs.String("scan", "", "")
		fInput    = fs.String("input", "", "")
		fFormat   = fs.String("format", "", "")
		fOutput   = fs.String("output", "", "")
		fMinSev   = fs.String("min-sev", "info", "")
		fVolMed   = fs.Float64("vol-med", 10, "")
		fVolHigh  = fs.Float64("vol-high", 50, "")
		fSim      = fs.String("sim", "", "")
		fSize     = fs.String("size", "5MB", "")
		fChunk    = fs.String("chunk", "", "")
		fInterval = fs.Duration("interval", time.Second, "")
		fNoColor  = fs.Bool("no-color", false, "")
		fTop      = fs.Int("top", topN, "")
		fLearn    = fs.String("learn", "", "")
		fBase     = fs.String("baseline", "", "")
	)
	inputs, err := parseInterleaved(fs, os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(1)
	}
	if *fNoColor {
		noColor = true
	}
	volMed, volHigh = int64(*fVolMed*(1<<20)), int64(*fVolHigh*(1<<20))
	topN, learnPath, baselinePath = *fTop, *fLearn, *fBase
	if volMed <= 0 || volHigh < volMed {
		errMsg("need 0 < --vol-med ≤ --vol-high")
		os.Exit(1)
	}
	if _, ok := sevRank[strings.ToLower(*fMinSev)]; !ok {
		errMsg("unknown --min-sev " + *fMinSev)
		os.Exit(1)
	}
	format := *fFormat
	if format == "" {
		format = "txt"
	}
	for _, p := range []string{*fScan, *fInput} {
		if p != "" {
			inputs = append(inputs, p)
		}
	}

	switch {
	case *fVersion:
		fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, TAGLINE)
		return
	case *fSelf:
		if !runSelfTest() {
			os.Exit(1)
		}
		return
	case *fHowto:
		if noColor {
			fmt.Print(howtoText())
		} else {
			showHowto()
		}
		return
	case *fSim != "":
		sz, err := parseSize(*fSize)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		ch := strings.ToLower(*fSim)
		chunkS := *fChunk
		if chunkS == "" {
			chunkS = map[string]string{"dns": "120", "icmp": "512", "https": "1048576", "cloud": "4194304", "ssh": "33554432"}[ch]
		}
		chunk, err := parseSize(defaultStr(chunkS, "1"))
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		p := simParams{Channel: ch, Size: sz, Chunk: int(chunk), Interval: *fInterval}
		r, err := simulate(p)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		if *fFormat == "json" {
			b, _ := json.MarshalIndent(map[string]any{"params": p, "requests": r.Requests, "wire_bytes": r.Wire,
				"duration": r.Duration.String(), "rules": r.Rules}, "", "  ")
			writeOut(string(b), *fOutput)
			return
		}
		printSim(p, r)
		return
	case *fList:
		writeOut(renderReport(buildReport("catalog", "catalog", catalogAsFindings()), format), *fOutput)
		return
	case *fStats:
		printCatalogStatsText()
		return
	case *fSearch != "":
		writeOut(renderReport(buildReport("search:"+*fSearch, "catalog", entriesToFindings(searchCatalog(*fSearch))), format), *fOutput)
		return
	case *fCat != "":
		writeOut(renderReport(buildReport("category:"+*fCat, "catalog", entriesToFindings(filterByCategory(*fCat))), format), *fOutput)
		return
	case *fPlat != "":
		writeOut(renderReport(buildReport("platform:"+*fPlat, "catalog", entriesToFindings(filterByPlatform(*fPlat))), format), *fOutput)
		return
	case *fID != "":
		e, ok := catalogByID(*fID)
		if !ok {
			errMsg("no entry with ID " + *fID)
			os.Exit(1)
		}
		writeOut(renderReport(buildReport("entry:"+*fID, "catalog", entriesToFindings([]CatalogEntry{e})), format), *fOutput)
		return
	case *fSigma:
		writeOut(generateSigma(), *fOutput)
		return
	case *fCover:
		writeOut(attackCoverageText(), *fOutput)
		return
	case *fPlan:
		writeOut(renderReport(planReport(), format), *fOutput)
		return
	}

	var a analysis
	switch {
	case *fDemo:
		a = demoAnalysis()
	case len(inputs) > 0:
		a, err = analyzePaths(inputs)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
	default:
		mainMenu()
		return
	}
	stats := a.Report.Traffic
	a.Report = buildReport(a.Report.Mode, a.Report.Target, filterMinSev(a.Report.Findings, *fMinSev))
	a.Report.Traffic = stats
	if *fFormat == "" && *fOutput == "" {
		banner()
		printAnalysis(a)
	} else if err := writeOut(renderReport(a.Report, format), *fOutput); err != nil {
		errMsg(err.Error())
		os.Exit(1)
	} else {
		for _, n := range a.Notes {
			fmt.Fprintln(os.Stderr, "# "+n)
		}
	}
	for _, f := range a.Report.Findings {
		if sevRank[strings.ToLower(f.Severity)] >= sevRank["high"] {
			os.Exit(3)
		}
	}
}
