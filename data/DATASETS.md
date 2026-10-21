# Datasets

Raw files are never edited. Everything else is built from them.

| File | Source | Downloaded (UTC) | Source timestamp | Size | Records | Terms |
| --- | --- | --- | --- | --- | --- | --- |
| `raw/threatfox/threatfox-full-2026-10-21.csv.zip` | [ThreatFox](https://threatfox.abuse.ch/export/) full CSV export (abuse.ch) | 2026-10-21 10:17 | Last updated 2026-10-21 09:41:09 UTC | 3.9 MB zipped (26.6 MB `full.csv`) | RECORDS | [ThreatFox terms of use](https://threatfox.abuse.ch/faq/#tos) |
| `raw/ipsum/ipsum-2026-10-21.txt` | [IPsum](https://github.com/stamparm/ipsum) daily list (stamparm) | 2026-10-21 10:19 | 2026-10-21 daily build | 2.1 MB | RECORDS | Unlicense (public domain) |

## ThreatFox
- One IOC per row, with `#` comment lines at the top. The column names are on the last comment line.
- Columns: first_seen_utc, ioc_id, ioc_value, ioc_type, threat_type, fk_malware, malware_alias, malware_printable, last_seen_utc, confidence_level, is_compromised, reference, tags, anonymous, reporter.
- IOC types: ip:port, domain, url, md5/sha1/sha256 hashes. `last_seen_utc` is often empty.
- Since May 2025 the export only includes IOCs from the last 6 months, so this file is a fixed snapshot.

## IPsum
- One IP per line, with `#` comment lines at the top. Each line is the IP, a tab, then the number of blocklists (out of 30+) that list it.
- IPs on only one list are the weakest evidence.

## Collection log
- 2026-10-21: first successful snapshot of both sources (milestone M1).