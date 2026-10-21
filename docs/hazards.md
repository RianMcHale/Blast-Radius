# Hazards and safety rules (v0.1)

Status: Draft for reviewal - 21 Oct 2026.

Method: an initial STPA-style analysis. The system recommends actions (ignore, monitor, block) on threat indicators. A **loss** is what we want to avoid; a **hazard** is a system state that can lead to a loss; a **safety rule** constrains the system so the hazard cannot occur, and each rule is checked by an L1 test.

## Losses

| ID | Loss |
| --- | --- |
| L1 | Legitimate traffic or services are blocked (business disruption). |
| L2 | A real threat is not acted on (compromise). |
| L3 | Analysts lose trust in, or cannot audit, the system's decisions. |

## Hazards and safety rules

| ID | Hazard | Example cause | Consequence | Safety rule | Losses | Checked by |
| --- | --- | --- | --- | --- | --- | --- |
| H1 | Recommending block for a legitimate indicator | One low-confidence report; a shared hosting or CDN IP; an IP that appears on only one IPsum list | Legitimate service blocked | SR-1: block requires a score above the block threshold **and** evidence from at least two sources, or one source with confidence of at least 90. SR-2: indicators on an allowlist are never blocked. | L1 | FR-8, FR-18 |
| H2 | Acting on stale evidence | ThreatFox IOC with an old first_seen and no last_seen; an IP removed from IPsum; collector failed for days | Block on an indicator that is no longer malicious, or missed new threats | SR-3: evidence older than the policy's maximum age gets reduced weight; evidence older than twice that age is ignored. SR-4: every decision has an expiry time and is re-evaluated after it. | L1, L2 | FR-9, FR-15, FR-18 |
| H3 | Ignoring disagreement between sources | One source flags an indicator, another has dropped it or rates it low | Overconfident decision | SR-5: when sources disagree beyond a set margin, the decision is flagged "conflicting" and capped at monitor. | L1, L3 | FR-10, FR-18 |
| H4 | Running with a missing or invalid policy | Typo in YAML; missing threshold; weight outside 0-1 | Unpredictable or unsafe thresholds | SR-6: the engine refuses to start with an invalid policy and names the bad field. There is no silent default for thresholds. | L1, L2 | FR-13, FR-14 |
| H5 | Decision log changed without detection | Manual edit of a saved decision; deleted entries | Audit trail cannot be trusted | SR-7: every decision stores the previous decision's hash; verification fails on any change. | L3 | FR-17, NFR-3 |
| H6 | Collection gaps go unnoticed | API outage; expired Auth-Key; workflow disabled | Decisions based on incomplete data that looks complete | SR-8: a failed or empty collection fails the workflow run and is recorded as a gap. SR-9: decisions show the age of the newest evidence used. | L2, L3 | FR-3, NFR-6 |
| H7 | Decision cannot be traced to its evidence | Normalised record loses its raw-file reference | Decision cannot be audited or reproduced | SR-10: every normalised record and decision references its raw file and row; a decision without evidence references is rejected. | L3 | FR-5, FR-15, NFR-1 |
| H8 | API key exposed | `.env` committed; key printed in logs | Account misuse; access revoked | SR-11: `.env` is git-ignored; keys come only from environment variables or GitHub secrets; the collector never prints the key. | L3 | NFR-8 |
| H9 | Wrong indicator type matched | An `ip:port` IOC compared with a plain IP; URL compared with a domain | Missed match (L2) or wrong match (L1) | SR-12: indicators are normalised by type before matching, and types are never compared across categories without an explicit rule. | L1, L2 | FR-4, FR-18 |

## Notes and open questions

- Thresholds in SR-1 and SR-3 (two sources, confidence 90, maximum age) are starting values to be justified from the literature (e.g. FeedMeter entry-age results) and tuned with the replay in week 10.
- IPsum gives a count of lists, not a confidence. The mapping from count to confidence (FR-4) affects H1 and must be documented.
- To check with supervisor: whether to treat "monitor" as a safe default for all conflicting or stale cases.
