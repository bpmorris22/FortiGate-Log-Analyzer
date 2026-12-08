# FortiGate Log Analyzer

A single-file Windows GUI (HTA) for triaging **FortiGate / FortiOS logs exactly as they come off the appliance** - the Log & Report "Download" files from the GUI, syslog captures, FortiAnalyzer raw exports (key=value lines, plain or `.gz`), or the compressed rolled disk logs copied off the box (FLZ4). Point it at a folder of mixed log types and it answers the questions an incident responder asks of a firewall:

- **Who logged in to it?** Every admin login attempt per source and username, each successful session, and whether the management interface is reachable from the Internet.
- **What changed?** Every configuration change (path, object, old -> new attributes, who, from where), with admin-account, VIP, policy and logging changes flagged.
- **Who came in over VPN, and what did they do?** Per VPN user: internal addresses tried and answered, data pulled per host, remote execution, Internet relay. SSL-VPN and PPTP logins per user and source country, password guessing, shared / generic accounts (guest, test, admin...), the device FortiClient reported for each connection (default Windows Server names and public client addresses flagged), and IPsec peers (including Internet IKE scanning).
- **Is the firewall itself compromised?** Sessions the appliance opened on its own: back to an Internet address that had just reached its SSL-VPN or admin port, into the internal network on admin ports, large uploads and unanswered callbacks. SSL-VPN daemon (sslvpnd) crashes - Fortinet's published exploitation indicator - and every FortiOS version the logs reveal (crash dumps, upgrades) checked against FortiOS vulnerabilities exploited in the wild; admin accounts created and later deleted after Internet logins, MFA removed, the config file downloaded.
- **What was exposed, and what left?** Services that answered sessions from the Internet, internal admin-port fan-out (lateral movement), the largest uploads, and Internet destinations by bytes out.
- **What did the security profiles catch?** Antivirus, IPS, application control (remote-access tools, remote execution such as WMI process creation / PsExec / PowerShell, and ping sweeps flagged), web filter, SSL inspection (servers with blocklisted certificates such as Ransomware C&C) and DoS-policy anomalies.
- **When?** The Activity over time tab charts admin and VPN logins (success / fail, by method), traffic volume, sessions, malware and other security-profile events, config changes and IOC hits per hour or day - with export coverage gaps hatched so missing data never reads as quiet.

Part of the DFIR toolkit family (Artifact Finder, the EZ-tool wrappers, Hayabusa, Hawk, UAC, vSphere and Data Domain triage).

## How it works

The `.hta` is the launcher and the viewer. A PowerShell engine is embedded in it; on **Process** it is written next to the output and run. The engine's C# core (compiled in-process with Add-Type) streams every line once - roughly **10 to 20 seconds per GB of log text** - and writes:

| Output | What it is |
|---|---|
| `<host>-FortiGate-<stamp>.json` | Every table as a preview of up to 6000 rows, with true totals and full-data outcome counts - what the viewer loads. Priority rows (allowed malware, risky config changes, admin logins from the Internet, accepted inbound sources...) are always kept first. |
| `<stamp>_<table>.csv` | Every table in full (Open full CSV in the viewer). Event lists stream to disk while the logs are read, so nothing is dropped. |
| `<stamp>_traffic_rolled_up.csv` | Only on very large inputs: the least significant traffic rows (unanswered probes, denied scans), moved out of memory. Keeps their session, outcome and byte counts, not their lists of sources, ports and users. |
| `runinfo.json` | Family provenance entry (app, host, input, files, triage summary) |

Output goes to `_Processed\<host>\FortiGate-Log-Analyzer\` next to the app. Flag rules and findings live in the viewer, so they can change without reprocessing.

## Manual

The full field manual - getting logs off the FortiGate, every tab, the flag reference, a worked example and troubleshooting, illustrated with synthetic data - is [docs/FortiGate-Log-Analyzer-Manual.html](docs/FortiGate-Log-Analyzer-Manual.html) (one self-contained HTML file; download it and open it in a browser). The app's **Instructions** button downloads and opens the latest copy.

## Quick start

1. Download `FortiGate-Log-Analyzer.hta` from the latest release (right-click > Properties > Unblock if Windows marks it).
2. Run it, pick the folder of exported logs (every file is sniffed; non-FortiGate files are skipped) or one log file - a single GUI download per run works fine.
3. Check **Target hostname** (filled from `devname=` when the logs carry it; GUI downloads usually do not, so type it), then **Process -> analyze**.
4. Start on **Overview**: the findings list is generated from every table - click a finding to open the table behind it.
5. Narrow with the filters: **Pivot** on an IP / CIDR / user / host across every tab (each tab shows how many rows match), **High only**, **Internet IPs only**, **Allowed / succeeded only**, **Off-hours only** (firewall local time), **Country** and **Volume**. Hover any control, tab, column or flag for what it means.

## Notes

- All times are UTC, from FortiOS `eventtime` (seconds, ms, us or ns are all recognised); `date` + `time` + `tz` is the fallback. A line with neither an epoch time nor a valid `tz` has an **unknown** UTC time: it keeps its local clock, is still counted, and is left out of UTC ordering, coverage and timing correlations (Overview says how many). If you know the firewall's offset, **assume device UTC offset** applies it to those lines only and records it as an assumption on each row.
- **Byte-identical input files are counted once.** The same export saved in two folders is one piece of evidence: both paths stay on Sources > Files (DuplicateOf, SHA-256) and Overview discloses it. Tick **count identical duplicate files again** to count every copy. The same path given twice is always read once. Repeated or overlapping lines across different exports are never removed.
- **Correlations stay within one firewall / VDOM.** Every table row carries its Device scope (devname / devid / VDOM); fail-then-success, account changes, VPN accounts and firmware are joined only within a scope. Lines without devname or devid form one explicit "(unidentified)" scope, and Overview warns when it sits beside named firewalls.
- Traffic direction comes from the interface roles (`wan` = Internet, `lan` / `dmz` = internal). An `undefined` role on a VPN session counts as internal, so IPsec or SD-WAN overlays with non-RFC1918 addressing are classified correctly; other undefined roles fall back to the address class, and Overview says how many sessions needed that. Bytes use the per-interval deltas, so long sessions are not double-counted.
- **Sessions are counted once, when they end.** Accepted means let through and answered; NoReply means let through but nothing came back. A private destination routed out of a WAN port counts as internal, not Internet.
- **The firewall-itself checks need the Local Traffic log.** They show endpoints, sizes and times, not content. SSL-VPN web mode also makes the firewall the source of sessions to bookmarked servers - rule it out first.
- **Rolled disk logs (FLZ4) are read as they are.** A damaged block is skipped and the file marked partial. A packed format the app cannot decode is refused and reported, never parsed as text.
- **Input completeness is reported.** Every file under the input gets a status (read, partial, failed, duplicate, not FortiGate); multi-member gzip files are followed member by member, with each member's header checked (reserved flag bits, header checksum) as well as its data CRC; any unreadable, invalid or partly decoded file raises a critical finding.
- Security-profile outcomes are mapped per record (blocked / allowed / unknown), so one blocked request never hides an allowed one, and an unrecognised action is never assumed blocked. Remote-execution and ping-sweep findings carry those counts and are worded as observed signatures / attempts - an allowed signature is not proof a command ran.
- "Succeeded after repeated failures" requires failures in the 24 h before the success, not just both in the totals.
- **Coverage gaps are called out.** A GUI download stops at a row limit, so a busy log type (forward traffic) can cover hours while the others cover days. Overview shows the span of each log type; export busy types day by day.
- FortiOS versions are matched against a built-in list of in-the-wild FortiOS vulnerabilities (Fortinet PSIRT ranges per branch); confirm the exact build against the advisory. A crash is judged on the firmware named in its own crash dump, and a version that was vulnerable earlier in the logs is still reported after an upgrade.
- A forward-traffic log that holds only denied sessions is called out - accepted traffic (and so exfiltration) cannot be judged from it.
- Uploads through a forward proxy / SASE (Zscaler, Netskope and similar) are tagged and not scored as exfiltration.
- Only traffic that crosses the firewall is logged; same-subnet traffic and policies with logging off leave no trace.
- Not read in this version: FortiAnalyzer CSV exports and CEF-format syslog.

## Command line

```
mshta "FortiGate-Log-Analyzer.hta" "<input>" ["<outDir>"] [/auto] [/from:yyyy-MM-dd] [/to:yyyy-MM-dd]
```

`<input>` is a log folder or file (processed with `/auto`), a run `.json`, or an output folder (reloads its newest run). `/from` / `/to` set the case window: it filters the views and is recorded in runinfo, never scores.

## License

MIT (c) 2026 Ben Morris
