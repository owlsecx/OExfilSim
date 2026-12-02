package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func init() {
	planReportFn = func() Report {
		entries := append([]CatalogEntry{}, catalog...)
		sort.SliceStable(entries, func(i, j int) bool {
			return sevRank[strings.ToLower(entries[i].Severity)] > sevRank[strings.ToLower(entries[j].Severity)]
		})
		return buildReport("plan", "catalog", entriesToFindings(entries))
	}
}

// ====================================================================
//  DEMO SAMPLE + PLAN REPORT (hooks; tools may override planReportFn)
// ====================================================================

// planReportFn lets a tool supply a custom planner report for CLI --plan.
var planReportFn = defaultPlanReport

// planReport returns the planner report for the CLI --plan path.
func planReport() Report { return planReportFn() }

// defaultPlanReport ranks the catalog by severity into a plan report.
func defaultPlanReport() Report {
	entries := append([]CatalogEntry{}, catalog...)
	sort.SliceStable(entries, func(i, j int) bool {
		return sevRank[strings.ToLower(entries[i].Severity)] > sevRank[strings.ToLower(entries[j].Severity)]
	})
	return buildReport("plan", "catalog", entriesToFindings(entries))
}

func interactiveBrowse() {
	for {
		sel := strings.TrimLeft(menu("Catalog Browser", []menuItem{
			{"1", "List all", "every technique in the catalog", CY + B},
			{"2", "Search", "free-text search across entries", CY + B},
			{"3", "By category", "filter by category", CY + B},
			{"4", "By platform", "filter by platform", CY + B},
			{"5", "Show entry by ID", "full card for one technique", CY + B},
		}), "0")
		switch sel {
		case "1":
			clear()
			banner()
			printCatalogTable(catalog)
			pause()
		case "2":
			q := prompt("query")
			clear()
			banner()
			printCatalogTable(searchCatalog(q))
			pause()
		case "3":
			cats := categories()
			fmt.Println()
			for i, c := range cats {
				fmt.Printf("   %s %s\n", col(fmt.Sprintf("[%d]", i+1), CY+B), col(c, W))
			}
			idx := prompt("category #")
			if n, err := strconv.Atoi(idx); err == nil && n >= 1 && n <= len(cats) {
				clear()
				banner()
				printCatalogTable(filterByCategory(cats[n-1]))
				pause()
			}
		case "4":
			ps := platforms()
			fmt.Println()
			for i, p := range ps {
				fmt.Printf("   %s %s\n", col(fmt.Sprintf("[%d]", i+1), CY+B), col(p, W))
			}
			idx := prompt("platform #")
			if n, err := strconv.Atoi(idx); err == nil && n >= 1 && n <= len(ps) {
				clear()
				banner()
				printCatalogTable(filterByPlatform(ps[n-1]))
				pause()
			}
		case "5":
			id := prompt("entry ID")
			if e, ok := catalogByID(id); ok {
				clear()
				banner()
				showEntry(e)
			} else {
				errMsg("No entry with ID " + id)
			}
			pause()
		case "":
			return
		}
	}
}

func interactiveStats() {
	clear()
	banner()
	sectionHeader("Catalog Statistics")
	bySev := map[string]int{}
	byCat := map[string]int{}
	byPlat := map[string]int{}
	markerCount := 0
	for _, e := range catalog {
		bySev[strings.ToLower(e.Severity)]++
		byCat[e.Category]++
		byPlat[e.Platform]++
		markerCount += len(e.Markers)
	}
	info(fmt.Sprintf("Catalog entries : %d", len(catalog)))
	info(fmt.Sprintf("Scan markers    : %d", markerCount))
	info(fmt.Sprintf("Categories      : %d", len(byCat)))
	info(fmt.Sprintf("Platforms       : %d", len(byPlat)))
	fmt.Println()
	fmt.Println("  " + col("By severity:", CY+B))
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if bySev[s] > 0 {
			bar := strings.Repeat("█", bySev[s])
			fmt.Printf("    %-9s %s %d\n", s, col(bar, sevColor(s)), bySev[s])
		}
	}
	fmt.Println()
	fmt.Println("  " + col("By category:", CY+B))
	var cs []string
	for c := range byCat {
		cs = append(cs, c)
	}
	sort.Strings(cs)
	for _, c := range cs {
		fmt.Printf("    %-28s %d\n", c, byCat[c])
	}
}

func uiAnalyze() {
	sectionHeader("Analyze Traffic / Logs / Scripts")
	info("pcap · pcapng · Zeek conn/dns/ssl/http (TSV or JSON) · flow CSV · scripts")
	in := prompt("path(s), space separated")
	if in == "" {
		return
	}
	a, err := analyzePaths(strings.Fields(in))
	if err != nil {
		errMsg(err.Error())
		return
	}
	lastAnalysis = &a
	clear()
	banner()
	printAnalysis(a)
}

func uiBaseline() {
	sectionHeader("Host Baseline")
	info("learn: record each host's destinations, egress rate and DNS domains (merges into the file)")
	info("compare: flag never-seen destinations, new hosts, rate spikes, new heavy DNS domains")
	mode := strings.ToLower(prompt("[l]earn or [c]ompare"))
	file := prompt("baseline file (blank = oexfil-baseline.json)")
	if file == "" {
		file = "oexfil-baseline.json"
	}
	in := prompt("capture / Zeek / flow CSV path(s), space separated")
	if in == "" {
		return
	}
	learnPath, baselinePath = "", ""
	switch {
	case strings.HasPrefix(mode, "l"):
		learnPath = file
	case strings.HasPrefix(mode, "c"):
		baselinePath = file
	default:
		errMsg("choose l or c")
		return
	}
	a, err := analyzePaths(strings.Fields(in))
	learnPath, baselinePath = "", ""
	if err != nil {
		errMsg(err.Error())
		return
	}
	lastAnalysis = &a
	if mode[0] == 'l' {
		for _, n := range a.Notes {
			okMsg(n)
		}
		return
	}
	clear()
	banner()
	printAnalysis(a)
}

func interactiveExport() {
	sectionHeader("Export")
	var rep Report
	if lastAnalysis != nil {
		rep = lastAnalysis.Report
		info("exporting the last analysis (" + rep.Target + ")")
	} else {
		rep = buildReport("catalog-dump", "catalog", catalogAsFindings())
		info("no analysis yet — exporting the technique catalog")
	}
	f := prompt("format txt|md|json|csv|sarif")
	if f == "" {
		f = "txt"
	}
	out := prompt("output file (blank=stdout)")
	if err := writeOut(renderReport(rep, f), out); err != nil {
		errMsg(err.Error())
	} else if out != "" {
		okMsg("wrote " + out)
	}
}

var tuiActions = []struct {
	name, desc string
	run        func()
}{
	{"Analyze traffic / logs", "pcap · Zeek · flow CSV · scripts", func() { uiAnalyze(); pause() }},
	{"Host baseline", "learn normal egress · flag deviations", func() { uiBaseline(); pause() }},
	{"Channel simulator", "which detections would a test trip?", func() { uiSimulate(); pause() }},
	{"Run demo", "synthetic capture, 7 exfil / C2 channels", func() { runDemo(); pause() }},
	{"Catalog browser", "techniques, markers, detection", interactiveBrowse},
	{"Catalog statistics", "severity / category breakdown", func() { interactiveStats(); pause() }},
	{"ATT&CK coverage matrix", "tactic / technique coverage", func() { attackCoverage(); pause() }},
	{"MITRE technique index", "pivot the catalog by technique", menuShowMitre},
	{"Detection rules (Sigma)", "generate Sigma from markers", menuSigma},
	{"Export", "last analysis or catalog", func() { interactiveExport(); pause() }},
	{"Self-test", "parser + detector regression suite", func() { runSelfTest(); pause() }},
}

func mainMenu() {
	for {
		items := make([]menuItem, len(tuiActions))
		for i, a := range tuiActions {
			items[i] = menuItem{key: strconv.Itoa(i + 1), name: a.name, desc: a.desc, clr: CY + B}
		}
		sel := strings.TrimLeft(strings.TrimSpace(menu("Main Menu", items)), "0")
		if sel == "" || strings.EqualFold(sel, "q") {
			clear()
			okMsg("Goodbye. Offline analysis only — nothing was sent.")
			return
		}
		if strings.EqualFold(sel, "h") || strings.EqualFold(sel, "help") || sel == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(sel)
		if err != nil || n < 1 || n > len(tuiActions) {
			warnMsg("unknown selection")
			pause()
			continue
		}
		clear()
		banner()
		tuiActions[n-1].run()
	}
}
