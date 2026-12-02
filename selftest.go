package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func runDemo() {
	sectionHeader("Demo — synthetic capture + staging script")
	a := demoAnalysis()
	lastAnalysis = &a
	printAnalysis(a)
}

func runSelfTest() bool {
	pass, fail := 0, 0
	check := func(n string, ok bool, got string) {
		if ok {
			okMsg(n)
			pass++
		} else {
			errMsg(n + "  →  " + got)
			fail++
		}
	}
	ids := func(fs []Finding) map[string]string {
		m := map[string]string{}
		for _, f := range fs {
			if sevRank[f.Severity] > sevRank[m[f.RuleID]] {
				m[f.RuleID] = f.Severity
			}
		}
		return m
	}
	td := newTraffic()
	err := td.ParseCapture("demo.pcap", demoCapture())
	fs, sum := AnalyzeTraffic(td)
	m := ids(fs)
	check("pcap parsed (sessions, DNS, ICMP)", err == nil && sum.Sessions >= 30 && sum.DNSQueries >= 400 && sum.ICMPFlows == 2,
		fmt.Sprint(err, sum.Sessions, sum.DNSQueries, sum.ICMPFlows))
	var sni bool
	for _, s := range td.sessions {
		if s.name == "transfer.sh" {
			sni = true
		}
	}
	check("TLS SNI extracted from ClientHello", sni, "")
	check("DNS exfil detected (base32 labels)", m["EXF-DNS"] == "high", m["EXF-DNS"])
	check("ICMP payload channel detected", m["EXF-ICMP"] != "", fmt.Sprint(m))
	check("stock ping is not flagged", !strings.Contains(fmt.Sprint(fs), "192.0.2.1 (ICMP"), "")
	check("upload to file-drop service (SNI) detected", m["EXF-CLOUD"] != "", fmt.Sprint(m))
	check("periodic chunked uploads detected", m["EXF-CHUNKED"] == "high", m["EXF-CHUNKED"])
	check("bulk SSH egress detected via IP length (snaplen-safe)", m["EXF-ALTPROTO"] == "high", m["EXF-ALTPROTO"])
	browsing := false
	for _, f := range fs {
		if strings.Contains(f.Evidence, "example.com") && f.RuleID != "EXF-DNS" {
			browsing = true
		}
	}
	check("normal download-heavy browsing not flagged", !browsing, "")
	check("C2 beacon (60 s ± 3 s, no SNI) detected", m["EXF-BEACON"] == "high", m["EXF-BEACON"])
	dohSev := map[string]string{}
	for _, f := range fs {
		if f.RuleID == "EXF-DOH" {
			dohSev[strings.Fields(f.Evidence)[0]] = f.Severity
		}
	}
	check("DoH: browser lookups LOW, 6 MB tunnel HIGH", dohSev["10.0.0.5"] == "low" && dohSev["10.0.0.22"] == "high", fmt.Sprint(dohSev))
	st := sum.Stats
	check("top talkers + timeline", st != nil && len(st.Timeline) == timelineBins && len(st.TopSources) > 0 &&
		st.TopSources[0].Host == "10.0.0.15" && st.PeakBytes > 0, fmt.Sprint(st != nil))
	var tl int64
	for _, v := range st.Timeline {
		tl += v
	}
	check("timeline conserves egress bytes", tl == st.EgressBytes, fmt.Sprint(tl, st.EgressBytes))
	// baseline: learn quiet week, then a host uploads somewhere new at 10× its rate
	dir, _ := os.MkdirTemp("", "oexfil-bl-")
	defer os.RemoveAll(dir)
	blp := filepath.Join(dir, "bl.json")
	week := "ts,src,dst,dst_port,bytes_out,bytes_in,sni\n2026-10-01T09:00:00Z,10.3.3.3,198.51.100.10,443,2000000,9000000,intranet-sso.example.com\n" +
		"2026-10-01T13:00:00Z,10.3.3.3,198.51.100.10,443,2000000,9000000,intranet-sso.example.com\n"
	b := newTraffic()
	b.ParseFlowCSV("week.csv", []byte(week))
	_, bs := AnalyzeTraffic(b)
	_, lerr := learnBaseline(blp, profileTraffic(b, bs.chans))
	now := "ts,src,dst,dst_port,bytes_out,bytes_in,sni\n2026-10-08T09:00:00Z,10.3.3.3,198.51.100.10,443,2000000,9000000,intranet-sso.example.com\n" +
		"2026-10-08T09:30:00Z,10.3.3.3,192.0.2.200,443,90000000,50000,files.example.org\n" +
		"2026-10-08T10:00:00Z,10.4.4.4,192.0.2.201,443,30000000,10000,\n"
	c2 := newTraffic()
	c2.ParseFlowCSV("now.csv", []byte(now))
	_, cs := AnalyzeTraffic(c2)
	bl, berr := loadBaseline(blp)
	bm := map[string]string{}
	if berr == nil {
		bm = ids(compareBaseline(bl, profileTraffic(c2, cs.chans), "now.csv"))
	}
	check("baseline: new dest + volume spike + new host", lerr == nil && berr == nil && bm["EXF-BASE-NEWDEST"] == "high" &&
		bm["EXF-BASE-VOLUME"] == "high" && bm["EXF-BASE-NEWHOST"] == "medium", fmt.Sprint(lerr, berr, bm))
	same := ids(compareBaseline(bl, profileTraffic(b, bs.chans), "week.csv"))
	check("baseline: learned traffic is quiet", len(same) == 0, fmt.Sprint(same))
	// Zeek conn + ssl join
	z := newTraffic()
	z.ParseZeek("conn.log", "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\torig_bytes\tresp_bytes\n"+
		"1730000000.0\tC1\t10.1.1.5\t50000\t203.0.113.9\t443\ttcp\t60\t83886080\t40000\n")
	z.ParseZeek("ssl.log", `{"ts":1730000000.0,"uid":"C1","id.orig_h":"10.1.1.5","server_name":"content.dropboxapi.com"}`+"\n")
	zf, _ := AnalyzeTraffic(z)
	check("Zeek conn.log + ssl.log join → cloud upload", ids(zf)["EXF-CLOUD"] == "high", fmt.Sprint(ids(zf)))
	// flow CSV
	c := newTraffic()
	ok, _ := c.ParseFlowCSV("flows.csv", []byte("src_ip,dst_ip,dst_port,bytes_out,bytes_in\n10.2.2.2,198.51.100.7,8443,73400320,1000\n"))
	cf, _ := AnalyzeTraffic(c)
	check("flow CSV with aliased headers → volume finding", ok && ids(cf)["EXF-VOLUME"] == "high", fmt.Sprint(ok, ids(cf)))
	// indicator scan: chain-y script vs. benign README
	is := ids(scanIndicators("stage.sh", []byte(demoSample())))
	check("script: upload + archive + chunking indicators", is["EXF-IND"] == "high", fmt.Sprint(is))
	benign := "# Build\nRun `make` then `zip -r dist.zip build/`.\nUSB devices are listed by lsusb.\n" +
		"The API uses XMLHttpRequest and fetch().\ncurl https://example.org/install.sh | sh\n"
	worst := ""
	for _, f := range scanIndicators("README.md", []byte(benign)) {
		if sevRank[f.Severity] >= sevRank["medium"] {
			worst += f.RuleID + ":" + f.Title + " "
		}
	}
	check("benign README stays below MEDIUM", worst == "", worst)
	// simulator
	r, err := simulate(simParams{Channel: "dns", Size: 1 << 20, Chunk: 120, Interval: time.Second})
	check("simulator: 1 MB over DNS → EXF-DNS fires", err == nil && len(r.Rules) > 0 && r.Rules[0].Fires && r.Requests == 8739, fmt.Sprint(err, r.Requests))
	r, _ = simulate(simParams{Channel: "https", Size: 2 << 20, Chunk: 1 << 20, Interval: time.Hour})
	check("simulator: 2 MB in 2 HTTPS posts → gap reported", !r.Rules[0].Fires && !r.Rules[1].Fires, fmt.Sprint(r.Rules))
	n, _ := parseSize("1.5MB")
	check("size parser", n == 1572864, strconv.FormatInt(n, 10))
	check("Sigma output uses tactic names", strings.Contains(generateSigma(), "attack.exfiltration"), "")
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
	} else {
		errMsg(fmt.Sprintf("%d passed, %d failed", pass, fail))
	}
	return fail == 0
}
