package main

import (
	"fmt"
	"sort"
	"strings"
)

// ====================================================================
//  CATALOG (tool-specific knowledge base)
// ====================================================================

var catalog = []CatalogEntry{
	{
		ID: "EX-DNS", Name: "DNS exfil (TXT/long labels)", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1048.003", Severity: "high",
		Summary:   "Chunk data into DNS labels/TXT queries.",
		Detail:    "Chunk data into DNS labels/TXT queries. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DNS exfil (TXT/long labels)", "# MITRE T1048.003"},
		Markers:   []string{"dns.?exfil|TXT.*exfil|long.?label"},
		Detection: []string{"Hunt markers of DNS exfil (TXT/long labels)", "Map to T1048.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1048.003"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-HTTPS", Name: "HTTPS POST exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1041", Severity: "high",
		Summary:   "POST chunks to attacker HTTPS endpoint.",
		Detail:    "POST chunks to attacker HTTPS endpoint. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# HTTPS POST exfil", "# MITRE T1041"},
		Markers:   []string{"https?://.*/(upload|exfil|collect)", "Content-Type:\\s*application/octet-stream"},
		Detection: []string{"Hunt markers of HTTPS POST exfil", "Map to T1041", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1041"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-ICMP", Name: "ICMP exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1048", Severity: "medium",
		Summary:   "Data in ICMP echo payloads.",
		Detail:    "Data in ICMP echo payloads. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# ICMP exfil", "# MITRE T1048"},
		Markers:   []string{"icmp.?exfil|echo.?payload.?data"},
		Detection: []string{"Hunt markers of ICMP exfil", "Map to T1048", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1048"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-EMAIL", Name: "Email exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1048.003", Severity: "medium",
		Summary:   "SMTP send of archived loot.",
		Detail:    "SMTP send of archived loot. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Email exfil", "# MITRE T1048.003"},
		Markers:   []string{"smtp|Send-MailMessage|mailto:.*exfil"},
		Detection: []string{"Hunt markers of Email exfil", "Map to T1048.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1048.003"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-CLOUD", Name: "Cloud storage exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1567.002", Severity: "high",
		Summary:   "Upload to S3/Dropbox/Drive/MEGA.",
		Detail:    "Upload to S3/Dropbox/Drive/MEGA. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Cloud storage exfil", "# MITRE T1567.002"},
		Markers:   []string{"s3://|dropboxapi|googleapis.com/upload|mega\\.nz"},
		Detection: []string{"Hunt markers of Cloud storage exfil", "Map to T1567.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1567.002"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-GITHUB", Name: "GitHub/Gist exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1567.001", Severity: "medium",
		Summary:   "Push loot to Gist/repo.",
		Detail:    "Push loot to Gist/repo. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# GitHub/Gist exfil", "# MITRE T1567.001"},
		Markers:   []string{"gist\\.github|api\\.github\\.com.*gists"},
		Detection: []string{"Hunt markers of GitHub/Gist exfil", "Map to T1567.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1567.001"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-SLACK", Name: "Slack/Discord webhook exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1567", Severity: "medium",
		Summary:   "POST loot to webhook.",
		Detail:    "POST loot to webhook. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Slack/Discord webhook exfil", "# MITRE T1567"},
		Markers:   []string{"hooks\\.slack\\.com|discord\\.com/api/webhooks"},
		Detection: []string{"Hunt markers of Slack/Discord webhook exfil", "Map to T1567", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1567"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-FTP", Name: "FTP/SFTP exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1048", Severity: "medium",
		Summary:   "FTP put of archives.",
		Detail:    "FTP put of archives. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# FTP/SFTP exfil", "# MITRE T1048"},
		Markers:   []string{"\\bftp\\b.*put|sftp.*put|curl\\s+-T"},
		Detection: []string{"Hunt markers of FTP/SFTP exfil", "Map to T1048", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1048"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-SMB", Name: "SMB exfil to attacker share", Category: "Exfil", Platform: "windows",
		Tactic: "TA0010", Technique: "T1048", Severity: "medium",
		Summary:   "Copy loot to attacker SMB.",
		Detail:    "Copy loot to attacker SMB. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SMB exfil to attacker share", "# MITRE T1048"},
		Markers:   []string{"copy\\s+.*\\\\\\\\\\\\\\\\\\d+\\.\\d+|net\\s+use\\s+\\\\\\\\\\\\\\\\"},
		Detection: []string{"Hunt markers of SMB exfil to attacker share", "Map to T1048", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1048"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-DNS-DoH", Name: "DoH exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1048.003", Severity: "high",
		Summary:   "Exfil over DNS-over-HTTPS.",
		Detail:    "Exfil over DNS-over-HTTPS. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DoH exfil", "# MITRE T1048.003"},
		Markers:   []string{"dns-query|application/dns-message|dns\\.google"},
		Detection: []string{"Hunt markers of DoH exfil", "Map to T1048.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1048.003"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-CHUNK", Name: "Chunking strategy", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1030", Severity: "medium",
		Summary:   "Split data into small chunks.",
		Detail:    "Split data into small chunks. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Chunking strategy", "# MITRE T1030"},
		Markers:   []string{"chunk.?size|split\\s+-b|dd\\s+bs="},
		Detection: []string{"Hunt markers of Chunking strategy", "Map to T1030", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1030"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-ENCRYPT", Name: "Encrypted exfil archive", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1560.001", Severity: "medium",
		Summary:   "Encrypt before exfil (7z/gpg/openssl).",
		Detail:    "Encrypt before exfil (7z/gpg/openssl). For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Encrypted exfil archive", "# MITRE T1560.001"},
		Markers:   []string{"7z\\s+a\\s+-p|gpg\\s+-c|openssl\\s+(enc|aes)"},
		Detection: []string{"Hunt markers of Encrypted exfil archive", "Map to T1560.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1560.001"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-COMPRESS", Name: "Compressed staging", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1560", Severity: "low",
		Summary:   "zip/tar/cab before exfil.",
		Detail:    "zip/tar/cab before exfil. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Compressed staging", "# MITRE T1560"},
		Markers:   []string{"\\bzip\\b|\\btar\\s+cz|\\bmakecab\\b"},
		Detection: []string{"Hunt markers of Compressed staging", "Map to T1560", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1560"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-STEALTH", Name: "Low-and-slow timing", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1029", Severity: "medium",
		Summary:   "Throttle to evade volume alerts.",
		Detail:    "Throttle to evade volume alerts. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Low-and-slow timing", "# MITRE T1029"},
		Markers:   []string{"low.?and.?slow|sleep\\s+between|rate.?limit.?exfil"},
		Detection: []string{"Hunt markers of Low-and-slow timing", "Map to T1029", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1029"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-COVER", Name: "Cover traffic blending", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1001", Severity: "medium",
		Summary:   "Blend with legit CDN/API traffic.",
		Detail:    "Blend with legit CDN/API traffic. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Cover traffic blending", "# MITRE T1001"},
		Markers:   []string{"cover.?traffic|blend|mimic.?api"},
		Detection: []string{"Hunt markers of Cover traffic blending", "Map to T1001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1001"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-STEGO", Name: "Steganography exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1001.002", Severity: "low",
		Summary:   "Hide data in images/audio.",
		Detail:    "Hide data in images/audio. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Steganography exfil", "# MITRE T1001.002"},
		Markers:   []string{"steganograph|lsb.?embed|\\.png.*exfil"},
		Detection: []string{"Hunt markers of Steganography exfil", "Map to T1001.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1001.002"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-CLIPBOARD", Name: "Clipboard exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1115", Severity: "low",
		Summary:   "Stage via clipboard.",
		Detail:    "Stage via clipboard. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Clipboard exfil", "# MITRE T1115"},
		Markers:   []string{"clipboard|Get-Clipboard|xclip"},
		Detection: []string{"Hunt markers of Clipboard exfil", "Map to T1115", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1115"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-BROWSER", Name: "Browser-based exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1185", Severity: "medium",
		Summary:   "Use browser to POST loot.",
		Detail:    "Use browser to POST loot. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Browser-based exfil", "# MITRE T1185"},
		Markers:   []string{"XMLHttpRequest|fetch\\(.*upload"},
		Detection: []string{"Hunt markers of Browser-based exfil", "Map to T1185", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1185"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-WEBDAV", Name: "WebDAV PUT exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1048", Severity: "medium",
		Summary:   "PUT files via WebDAV.",
		Detail:    "PUT files via WebDAV. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# WebDAV PUT exfil", "# MITRE T1048"},
		Markers:   []string{"PROPPATCH|WebDAV.*PUT|curl\\s+-T.*DavWWWRoot"},
		Detection: []string{"Hunt markers of WebDAV PUT exfil", "Map to T1048", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1048"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-TOR", Name: "Tor exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1048", Severity: "medium",
		Summary:   "Exfil over Tor SOCKS.",
		Detail:    "Exfil over Tor SOCKS. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Tor exfil", "# MITRE T1048"},
		Markers:   []string{"socks5h://127\\.0\\.0\\.1:9050|\\.onion"},
		Detection: []string{"Hunt markers of Tor exfil", "Map to T1048", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1048"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-PHYSICAL", Name: "Physical exfil (USB)", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1052.001", Severity: "medium",
		Summary:   "Copy to removable media.",
		Detail:    "Copy to removable media. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Physical exfil (USB)", "# MITRE T1052.001"},
		Markers:   []string{"USB|removable|exfil.?drive"},
		Detection: []string{"Hunt markers of Physical exfil (USB)", "Map to T1052.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1052.001"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-SCHEDULED", Name: "Scheduled exfil job", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1029", Severity: "medium",
		Summary:   "Cron/task that ships loot periodically.",
		Detail:    "Cron/task that ships loot periodically. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Scheduled exfil job", "# MITRE T1029"},
		Markers:   []string{"exfil.*cron|scheduled.*exfil"},
		Detection: []string{"Hunt markers of Scheduled exfil job", "Map to T1029", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1029"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-ENTROPY", Name: "High-entropy transfer detect", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1041", Severity: "info",
		Summary:   "Defensive: flag high-entropy egress.",
		Detail:    "Defensive: flag high-entropy egress. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# High-entropy transfer detect", "# MITRE T1041"},
		Markers:   []string{"entropy.*egress|high.?entropy.?transfer"},
		Detection: []string{"Hunt markers of High-entropy transfer detect", "Map to T1041", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1041"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-VOLUME", Name: "Volume threshold detect", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1041", Severity: "info",
		Summary:   "Defensive: volume anomaly.",
		Detail:    "Defensive: volume anomaly. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Volume threshold detect", "# MITRE T1041"},
		Markers:   []string{"volume.?threshold|bytes.?egress"},
		Detection: []string{"Hunt markers of Volume threshold detect", "Map to T1041", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1041"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-DEST", Name: "Rare destination detect", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1041", Severity: "info",
		Summary:   "Defensive: rare external dest.",
		Detail:    "Defensive: rare external dest. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Rare destination detect", "# MITRE T1041"},
		Markers:   []string{"rare.?destination|first.?seen.?dest"},
		Detection: []string{"Hunt markers of Rare destination detect", "Map to T1041", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1041"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-DNS-LENGTH", Name: "Long DNS label detect", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1048.003", Severity: "info",
		Summary:   "Defensive: label length > 30.",
		Detail:    "Defensive: label length > 30. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Long DNS label detect", "# MITRE T1048.003"},
		Markers:   []string{"label.?length|long.?subdomain"},
		Detection: []string{"Hunt markers of Long DNS label detect", "Map to T1048.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1048.003"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-BASE64", Name: "Base64 blob in protocol", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1132", Severity: "medium",
		Summary:   "Large base64 in DNS/HTTP.",
		Detail:    "Large base64 in DNS/HTTP. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Base64 blob in protocol", "# MITRE T1132"},
		Markers:   []string{"[A-Za-z0-9+/]{80,}={0,2}"},
		Detection: []string{"Hunt markers of Base64 blob in protocol", "Map to T1132", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1132"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-HEX", Name: "Hex-encoded chunk", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1132", Severity: "low",
		Summary:   "Hex payload in query string.",
		Detail:    "Hex payload in query string. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Hex-encoded chunk", "# MITRE T1132"},
		Markers:   []string{"[0-9a-fA-F]{64,}"},
		Detection: []string{"Hunt markers of Hex-encoded chunk", "Map to T1132", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1132"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-ARCHIVE-PASS", Name: "Password-protected archive", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1560.001", Severity: "medium",
		Summary:   "Passworded zip/7z to evade DLP.",
		Detail:    "Passworded zip/7z to evade DLP. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Password-protected archive", "# MITRE T1560.001"},
		Markers:   []string{"-p[A-Za-z0-9]|password.?zip|encrypted.?archive"},
		Detection: []string{"Hunt markers of Password-protected archive", "Map to T1560.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1560.001"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-STAGING-DIR", Name: "Staging directory", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1074", Severity: "medium",
		Summary:   "Collect-to-stage dir before ship.",
		Detail:    "Collect-to-stage dir before ship. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Staging directory", "# MITRE T1074"},
		Markers:   []string{"/tmp/\\.stage|C:\\\\\\\\Users\\\\\\\\Public\\\\\\\\stage|staging.?dir"},
		Detection: []string{"Hunt markers of Staging directory", "Map to T1074", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1074"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-COLLECTION", Name: "Collection before exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0009", Technique: "T1005", Severity: "medium",
		Summary:   "Gather files matching patterns.",
		Detail:    "Gather files matching patterns. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Collection before exfil", "# MITRE T1005"},
		Markers:   []string{"collect.*(pdf|docx|xlsx|pst)|loot.?dir"},
		Detection: []string{"Hunt markers of Collection before exfil", "Map to T1005", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1005"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-KEYLOG", Name: "Keylog buffer exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0009", Technique: "T1056.001", Severity: "high",
		Summary:   "Ship keylog buffers.",
		Detail:    "Ship keylog buffers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Keylog buffer exfil", "# MITRE T1056.001"},
		Markers:   []string{"keylog|keystroke.*upload"},
		Detection: []string{"Hunt markers of Keylog buffer exfil", "Map to T1056.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1056.001"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-SCREEN", Name: "Screenshot exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0009", Technique: "T1113", Severity: "medium",
		Summary:   "Ship screenshots.",
		Detail:    "Ship screenshots. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Screenshot exfil", "# MITRE T1113"},
		Markers:   []string{"screenshot.*upload|CaptureScreen"},
		Detection: []string{"Hunt markers of Screenshot exfil", "Map to T1113", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1113"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-BROWSER-DATA", Name: "Browser data exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0009", Technique: "T1539", Severity: "high",
		Summary:   "Cookies/passwords archive upload.",
		Detail:    "Cookies/passwords archive upload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Browser data exfil", "# MITRE T1539"},
		Markers:   []string{"Login\\sData|cookies\\.sqlite|Browser.*exfil"},
		Detection: []string{"Hunt markers of Browser data exfil", "Map to T1539", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1539"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-LSASS", Name: "LSASS dump exfil", Category: "Exfil", Platform: "windows",
		Tactic: "TA0006", Technique: "T1003.001", Severity: "critical",
		Summary:   "Ship LSASS dump.",
		Detail:    "Ship LSASS dump. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# LSASS dump exfil", "# MITRE T1003.001"},
		Markers:   []string{"lsass.*\\.(dmp|bin)|procdump.*upload"},
		Detection: []string{"Hunt markers of LSASS dump exfil", "Map to T1003.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1003.001"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-NTDS", Name: "NTDS.dit exfil", Category: "Exfil", Platform: "windows",
		Tactic: "TA0006", Technique: "T1003.003", Severity: "critical",
		Summary:   "Ship ntds.dit + SYSTEM.",
		Detail:    "Ship ntds.dit + SYSTEM. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# NTDS.dit exfil", "# MITRE T1003.003"},
		Markers:   []string{"ntds\\.dit|ntdsutil.*ifm"},
		Detection: []string{"Hunt markers of NTDS.dit exfil", "Map to T1003.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1003.003"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-SAM", Name: "SAM hive exfil", Category: "Exfil", Platform: "windows",
		Tactic: "TA0006", Technique: "T1003.002", Severity: "high",
		Summary:   "Ship SAM/SECURITY/SYSTEM.",
		Detail:    "Ship SAM/SECURITY/SYSTEM. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SAM hive exfil", "# MITRE T1003.002"},
		Markers:   []string{"\\\\\\\\SAM\\b|reg\\s+save\\s+HKLM\\\\\\\\SAM"},
		Detection: []string{"Hunt markers of SAM hive exfil", "Map to T1003.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1003.002"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-SSH-KEYS", Name: "SSH key exfil", Category: "Exfil", Platform: "linux",
		Tactic: "TA0006", Technique: "T1552.004", Severity: "high",
		Summary:   "Ship id_rsa / known_hosts.",
		Detail:    "Ship id_rsa / known_hosts. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SSH key exfil", "# MITRE T1552.004"},
		Markers:   []string{"id_rsa|id_ed25519|\\.ssh/"},
		Detection: []string{"Hunt markers of SSH key exfil", "Map to T1552.004", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1552.004"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-CLOUD-TOKEN", Name: "Cloud token exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0006", Technique: "T1552", Severity: "high",
		Summary:   "Ship AWS/Azure/GCP tokens.",
		Detail:    "Ship AWS/Azure/GCP tokens. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Cloud token exfil", "# MITRE T1552"},
		Markers:   []string{"\\.aws/credentials|AZURE_.*TOKEN|application_default_credentials"},
		Detection: []string{"Hunt markers of Cloud token exfil", "Map to T1552", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1552"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-VPN-CONFIG", Name: "VPN config exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0006", Technique: "T1552", Severity: "medium",
		Summary:   "Ship ovpn/wg configs.",
		Detail:    "Ship ovpn/wg configs. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# VPN config exfil", "# MITRE T1552"},
		Markers:   []string{"\\.ovpn\\b|wg0\\.conf"},
		Detection: []string{"Hunt markers of VPN config exfil", "Map to T1552", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1552"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-DETECT-SCORE", Name: "Detection difficulty score", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1041", Severity: "info",
		Summary:   "Grade channel detectability A+..F.",
		Detail:    "Grade channel detectability A+..F. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Detection difficulty score", "# MITRE T1041"},
		Markers:   []string{"detect(ion)?.?score|detectability"},
		Detection: []string{"Hunt markers of Detection difficulty score", "Map to T1041", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1041"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-CHANNEL-PLAN", Name: "Channel selection plan", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1041", Severity: "info",
		Summary:   "Choose channel by egress policy.",
		Detail:    "Choose channel by egress policy. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Channel selection plan", "# MITRE T1041"},
		Markers:   []string{"channel.?plan|egress.?policy"},
		Detection: []string{"Hunt markers of Channel selection plan", "Map to T1041", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1041"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-RETRY", Name: "Retry / resume exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1041", Severity: "low",
		Summary:   "Resume interrupted transfers.",
		Detail:    "Resume interrupted transfers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Retry / resume exfil", "# MITRE T1041"},
		Markers:   []string{"resume.?upload|Range:\\s*bytes"},
		Detection: []string{"Hunt markers of Retry / resume exfil", "Map to T1041", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1041"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-PARALLEL", Name: "Parallel channel exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1041", Severity: "medium",
		Summary:   "Split across multiple channels.",
		Detail:    "Split across multiple channels. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Parallel channel exfil", "# MITRE T1041"},
		Markers:   []string{"parallel.?exfil|multi.?channel"},
		Detection: []string{"Hunt markers of Parallel channel exfil", "Map to T1041", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1041"},
		Tags:      []string{"exfil", "channel"},
	},
	{
		ID: "EX-DEADDROP", Name: "Dead-drop exfil", Category: "Exfil", Platform: "cross",
		Tactic: "TA0010", Technique: "T1102", Severity: "medium",
		Summary:   "Write to shared dead drop.",
		Detail:    "Write to shared dead drop. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Dead-drop exfil", "# MITRE T1102"},
		Markers:   []string{"dead.?drop|shared.?folder.?exfil"},
		Detection: []string{"Hunt markers of Dead-drop exfil", "Map to T1102", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1102"},
		Tags:      []string{"exfil", "channel"},
	},
}

// catalogByID returns the entry with the given id, or ok=false.
func catalogByID(id string) (CatalogEntry, bool) {
	for _, e := range catalog {
		if strings.EqualFold(e.ID, id) {
			return e, true
		}
	}
	return CatalogEntry{}, false
}

// categories returns the sorted distinct category set in the catalog.
func categories() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Category != "" && !seen[e.Category] {
			seen[e.Category] = true
			out = append(out, e.Category)
		}
	}
	sort.Strings(out)
	return out
}

// platforms returns the sorted distinct platform set in the catalog.
func platforms() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Platform != "" && !seen[e.Platform] {
			seen[e.Platform] = true
			out = append(out, e.Platform)
		}
	}
	sort.Strings(out)
	return out
}

// searchCatalog matches a free-text query against most text fields.
func searchCatalog(q string) []CatalogEntry {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	terms := strings.Fields(q)
	var out []CatalogEntry
	for _, e := range catalog {
		hay := strings.ToLower(strings.Join([]string{e.ID, e.Name, e.Category, e.Platform, e.Tactic, e.Technique, e.Summary, e.Detail, strings.Join(e.Commands, " "), strings.Join(e.Tags, " ")}, " "))
		all := true
		for _, t := range terms {
			if !strings.Contains(hay, t) {
				all = false
				break
			}
		}
		if all {
			out = append(out, e)
		}
	}
	return out
}

// filterByCategory returns catalog entries in a category (case-insensitive).
func filterByCategory(cat string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Category, cat) {
			out = append(out, e)
		}
	}
	return out
}

// filterByPlatform returns catalog entries for a platform.
func filterByPlatform(p string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Platform, p) || strings.EqualFold(e.Platform, "any") || strings.EqualFold(e.Platform, "cross") {
			out = append(out, e)
		}
	}
	return out
}

// ====================================================================
//  CATALOG BROWSER (shared interactive + CLI views)
// ====================================================================

// printCatalogTable prints a compact table of entries.
func printCatalogTable(entries []CatalogEntry) {
	if len(entries) == 0 {
		warnMsg("No catalog entries match.")
		return
	}
	rows := [][]string{}
	for _, e := range entries {
		rows = append(rows, []string{e.ID, trunc(e.Name, 34), e.Platform, strings.ToUpper(e.Severity), e.Technique})
	}
	table([]string{"ID", "NAME", "PLATFORM", "SEV", "MITRE"}, rows)
	fmt.Println()
	info(fmt.Sprintf("%d entr%s.", len(entries), plural(len(entries))))
}

// showEntry prints a full catalog entry card.
func showEntry(e CatalogEntry) {
	fmt.Println()
	fmt.Println("  " + col("╭─ "+e.ID+" — "+e.Name, CY+B))
	fmt.Println("  " + col("│ Category : ", DR) + col(e.Category, W))
	fmt.Println("  " + col("│ Platform : ", DR) + col(e.Platform, W))
	fmt.Println("  " + col("│ Severity : ", DR) + col(strings.ToUpper(e.Severity), sevColor(e.Severity)))
	fmt.Println("  " + col("│ Tactic   : ", DR) + col(e.Tactic, W))
	fmt.Println("  " + col("│ Technique: ", DR) + col(e.Technique, W))
	fmt.Println("  " + col("╰─", DR))
	fmt.Println("  " + col("Summary: ", CY+B) + col(e.Summary, W))
	if e.Detail != "" {
		fmt.Println()
		for _, ln := range wrap(e.Detail, 78) {
			fmt.Println("    " + col(ln, GY))
		}
	}
	if len(e.Commands) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Example / reference commands:", CY+B))
		for _, c := range e.Commands {
			fmt.Println("    " + col("$ ", DR) + col(c, W))
		}
	}
	if len(e.Markers) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Scan markers (regex):", CY+B))
		for _, m := range e.Markers {
			fmt.Println("    " + col(m, YLW))
		}
	}
	if len(e.Detection) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Detection guidance:", CY+B))
		for _, d := range e.Detection {
			fmt.Println("    " + col("• "+d, W))
		}
	}
	if len(e.Refs) > 0 {
		fmt.Println()
		fmt.Println("  " + col("References: ", DIM) + col(strings.Join(e.Refs, "  "), GY))
	}
}

// catalogAsFindings turns the catalog into findings for a reference dump.
func catalogAsFindings() []Finding {
	var fs []Finding
	for _, e := range catalog {
		fs = append(fs, Finding{
			RuleID:    e.ID,
			Title:     e.Name,
			Severity:  e.Severity,
			Score:     sevWeight[strings.ToLower(e.Severity)],
			Tactic:    e.Tactic,
			Technique: e.Technique,
			Detail:    e.Summary,
			Detection: strings.Join(e.Detection, "; "),
			Refs:      e.Refs,
			Fprint:    fingerprint(e.ID),
		})
	}
	return fs
}

// entriesToFindings converts catalog entries into findings for export.
func entriesToFindings(entries []CatalogEntry) []Finding {
	var fs []Finding
	for _, e := range entries {
		fs = append(fs, Finding{
			RuleID: e.ID, Title: e.Name, Severity: e.Severity,
			Score: sevWeight[strings.ToLower(e.Severity)], Tactic: e.Tactic,
			Technique: e.Technique, Detail: e.Summary,
			Detection: strings.Join(e.Detection, "; "), Refs: e.Refs,
			Fprint: fingerprint(e.ID),
		})
	}
	return fs
}

// printCatalogStatsText prints catalog stats as plain text (CLI).
func printCatalogStatsText() {
	bySev := map[string]int{}
	byCat := map[string]int{}
	markers := 0
	for _, e := range catalog {
		bySev[strings.ToLower(e.Severity)]++
		byCat[e.Category]++
		markers += len(e.Markers)
	}
	fmt.Printf("%s catalog: %d entries, %d markers, %d categories\n", APPNAME, len(catalog), markers, len(byCat))
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if bySev[s] > 0 {
			fmt.Printf("  %-9s %d\n", s, bySev[s])
		}
	}
	var cs []string
	for c := range byCat {
		cs = append(cs, c)
	}
	sort.Strings(cs)
	for _, c := range cs {
		fmt.Printf("  [cat] %-28s %d\n", c, byCat[c])
	}
}
