package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// isZeek detects Zeek TSV (#fields header) or Zeek-style JSON lines.
func isZeek(text string) bool {
	if strings.HasPrefix(text, "#separator") || strings.Contains(text[:min(len(text), 4096)], "\n#fields\t") {
		return true
	}
	t := strings.TrimSpace(text)
	return strings.HasPrefix(t, "{") && strings.Contains(t[:min(len(t), 2048)], `"id.orig_h"`)
}

// ParseZeek reads conn / dns / ssl / http logs. Rows are maps keyed by field.
func (td *trafficData) ParseZeek(name, text string) error {
	td.sources = append(td.sources, name)
	var fields []string
	sep := "\t"
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			continue
		}
		var row map[string]string
		switch {
		case strings.HasPrefix(ln, "#separator"):
			if v := strings.TrimSpace(strings.TrimPrefix(ln, "#separator")); strings.HasPrefix(v, `\x`) {
				if c, err := strconv.ParseUint(v[2:], 16, 8); err == nil {
					sep = string(rune(c))
				}
			}
			continue
		case strings.HasPrefix(ln, "#fields"):
			fields = strings.Split(ln, sep)[1:]
			continue
		case strings.HasPrefix(ln, "#"):
			continue
		case strings.HasPrefix(ln, "{"):
			var m map[string]any
			if json.Unmarshal([]byte(ln), &m) != nil {
				continue
			}
			row = map[string]string{}
			for k, v := range m {
				switch x := v.(type) {
				case string:
					row[k] = x
				case float64:
					row[k] = strconv.FormatFloat(x, 'f', -1, 64)
				}
			}
		default:
			if fields == nil {
				continue
			}
			vals := strings.Split(ln, sep)
			row = map[string]string{}
			for i, f := range fields {
				if i < len(vals) && vals[i] != "-" && vals[i] != "(empty)" {
					row[f] = vals[i]
				}
			}
		}
		td.zeekRow(row)
	}
	return nil
}

func (td *trafficData) zeekRow(r map[string]string) {
	ts := parseTime(r["ts"])
	td.seen(ts)
	switch {
	case r["query"] != "": // dns.log
		qt, _ := strconv.Atoi(r["qtype"])
		if qt == 0 {
			qt = map[string]int{"TXT": 16, "NULL": 10, "A": 1, "AAAA": 28, "CNAME": 5, "MX": 15}[r["qtype_name"]]
		}
		td.dns = append(td.dns, dnsQ{ts, r["id.orig_h"], strings.ToLower(strings.TrimSuffix(r["query"], ".")), qt})
	case r["server_name"] != "" && r["uid"] != "": // ssl.log
		td.zeekName[r["uid"]] = strings.ToLower(r["server_name"])
	case r["method"] != "" && r["uid"] != "": // http.log
		td.zeekMethod[r["uid"]] = r["method"]
		if h := r["host"]; h != "" {
			if _, ok := td.zeekName[r["uid"]]; !ok {
				td.zeekName[r["uid"]] = strings.ToLower(h)
			}
		}
	case r["id.orig_h"] != "" && r["proto"] != "": // conn.log
		dport, _ := strconv.Atoi(r["id.resp_p"])
		out, in := atoi64(r["orig_bytes"]), atoi64(r["resp_bytes"])
		if r["proto"] == "icmp" {
			if r["id.orig_p"] == "8" || r["id.orig_p"] == "128" { // echo request type
				k := r["id.orig_h"] + ">" + r["id.resp_h"]
				st := td.icmp[k]
				if st == nil {
					st = &icmpStat{src: r["id.orig_h"], dst: r["id.resp_h"], distinct: map[string]bool{}, first: ts}
					td.icmp[k] = st
				}
				n := int(atoi64(r["orig_pkts"]))
				if n == 0 {
					n = 1
				}
				st.count += n
				st.bytes += out
				st.last = ts
				if per := int(out) / n; per > st.maxLen {
					st.maxLen = per
				}
			}
			return
		}
		dur, _ := strconv.ParseFloat(r["duration"], 64)
		td.sessions = append(td.sessions, session{ts: ts, end: ts.Add(time.Duration(dur * float64(time.Second))),
			client: r["id.orig_h"], server: r["id.resp_h"], dport: dport, proto: r["proto"], out: out, in: in, uid: r["uid"]})
	}
}

// csvAliases maps generic flow-export headers to the fields we need.
var csvAliases = map[string][]string{
	"src":   {"src", "src_ip", "source", "source_ip", "srcaddr", "client", "orig_h", "id.orig_h", "src_addr"},
	"dst":   {"dst", "dst_ip", "dest", "destination", "destination_ip", "dstaddr", "server", "resp_h", "id.resp_h", "dst_addr"},
	"dport": {"dport", "dst_port", "dest_port", "destination_port", "dstport", "resp_p", "id.resp_p", "port"},
	"out":   {"bytes_out", "out_bytes", "orig_bytes", "sent_bytes", "bytes_sent", "tx_bytes", "src_bytes", "upload"},
	"in":    {"bytes_in", "in_bytes", "resp_bytes", "recv_bytes", "bytes_received", "rx_bytes", "dst_bytes", "download"},
	"ts":    {"ts", "time", "timestamp", "start", "start_time", "first_seen", "date"},
	"proto": {"proto", "protocol", "transport"},
	"name":  {"sni", "server_name", "host", "hostname", "domain", "url", "dst_host"},
}

// ParseFlowCSV reads a generic flow export with a recognisable header.
func (td *trafficData) ParseFlowCSV(name string, data []byte) (bool, error) {
	rd := csv.NewReader(bytes.NewReader(data))
	rd.FieldsPerRecord = -1
	rd.TrimLeadingSpace = true
	hdr, err := rd.Read()
	if err != nil {
		return false, nil
	}
	idx := map[string]int{}
	for i, h := range hdr {
		h = strings.ToLower(strings.TrimSpace(h))
		for k, aliases := range csvAliases {
			for _, a := range aliases {
				if h == a {
					if _, dup := idx[k]; !dup {
						idx[k] = i
					}
				}
			}
		}
	}
	_, hs := idx["src"]
	_, hd := idx["dst"]
	_, ho := idx["out"]
	if !hs || !hd || !ho {
		return false, nil
	}
	td.sources = append(td.sources, name)
	get := func(rec []string, k string) string {
		if i, ok := idx[k]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	for {
		rec, err := rd.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		ts := parseTime(get(rec, "ts"))
		td.seen(ts)
		dport, _ := strconv.Atoi(get(rec, "dport"))
		nm := strings.ToLower(get(rec, "name"))
		if u, err := url.Parse(nm); err == nil && u.Host != "" {
			nm = u.Hostname()
		}
		proto := strings.ToLower(get(rec, "proto"))
		if proto == "" {
			proto = "tcp"
		}
		td.sessions = append(td.sessions, session{ts: ts, end: ts, client: get(rec, "src"), server: get(rec, "dst"),
			dport: dport, proto: proto, out: atoi64(get(rec, "out")), in: atoi64(get(rec, "in")), name: nm})
	}
	return true, nil
}

// finalizeZeek attaches ssl/http names and methods to conn sessions.
func (td *trafficData) finalizeZeek() {
	for i := range td.sessions {
		s := &td.sessions[i]
		if s.uid == "" {
			continue
		}
		if n, ok := td.zeekName[s.uid]; ok && s.name == "" {
			s.name = n
		}
		if m, ok := td.zeekMethod[s.uid]; ok {
			s.method = m
		}
	}
}
