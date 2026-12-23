# ThreatCortex scoring model v1

A higher score suggests earlier analyst review. It is neither an exposure finding nor a probability of compromise. The engine preserves CVSS as separate vulnerability metadata. A missing score stays null even when its point contribution is zero.

## Categories and relevance

The [rule lists](../src/threatcortex/assessment/rules.py) case-fold normalized titles and descriptions and split punctuation into word boundaries. Underscores remain part of words. Phrases require consecutive complete tokens within one field. For example, “social-engineering” matches “social engineering” and “retail” does not match “AI”. A CVE identifier also triggers the vulnerability category.

Possible labels are Vulnerabilities and exploitation, Ransomware, Data breaches, Malware, Phishing and social engineering, Threat actors and campaigns, AI security, Cloud and identity security, Network security and Defensive guidance. All matching labels appear with their reasons. Other applies only when no label matches. Labels do not directly add points.

The default enterprise-v1 profile assigns 20 relevance points each to network infrastructure, identity, endpoint systems, cloud platforms and AI security. One or more matching terms earns the group's entire weight once. No matches gives zero. The report lists the matched terms and contribution of each group.

Custom JSON profiles must follow the [shipped example](../src/threatcortex/assessment/enterprise.json). Use exactly the five named groups. Each has an integer weight from 0 to 100 and 1–64 globally distinct terms of at most 80 characters. Use lowercase ASCII letters, digits and single spaces. Weights must total 100. Files are limited to 64 KiB. Use a new lowercase version label of up to 64 characters whenever changing rules or weights. Reusing a profile version targets the same saved assessment.

## Point calculation

All rounding uses nearest integer with ties rounded up. Factors add to at most 100.

| Factor | Rule |
| --- | --- |
| CVSS | Round the highest valid linked NVD base score times 2.5. Ignore missing, nonfinite and out-of-range scores. Record all IDs tied for the maximum. |
| KEV | 25 once for any linked CVE with a stored KEV entry, otherwise 0. List the matched IDs. |
| Reported threat | Highest matching cue tier, 0, 10 or 20. Repetition and multiple cues do not stack. |
| Publication | 15 for ages from zero through 24 hours, 10 through seven days, 5 through 30 days, otherwise 0. Missing or future times earn 0. Use elapsed UTC time, never retrieval time. |
| Technology | Round the 0–100 profile relevance score times 0.15. |

**20-point cues** include “actively exploited”, “active exploitation”, “exploited in the wild”, “exploitation in the wild”, “confirmed breach”, “ransomware attack” and “data stolen”.

**10-point cues** include “proof of concept”, “public exploit”, “exploit available”, “zero day”, “phishing campaign”, “malware campaign”, “data breach”, “credential theft”, “ransomware”, “malware” and “phishing”.

The fixed negation list suppresses directly preceded cues such as “not actively exploited” and “no evidence of active exploitation”. Topic classification still applies. Matching cannot reliably interpret quotation, attribution, hypotheticals, complex negation or sarcasm. Review the original evidence.

**Priority bands** are Low (0–24), Medium (25–49), High (50–74) and Urgent (75–100).

## Worked example

A two-day-old article reports an “actively exploited VPN vulnerability”. One linked CVE has a 9.0 base score and is in KEV. The VPN matches the network group only. CVSS contributes 23, KEV 25, reporting 20, publication 10 and technology 3. The total is **81, Urgent**. Without that CVSS score the same report earns 58, High, and identifies the missing score.

## Evidence limitations

The saved assessment flags missing links, absent NVD rows, missing or invalid CVSS per CVE, unavailable KEV catalog, unknown or future publication times, absent reporting cues and absent profile matches. A populated catalog with no matching CVE contributes zero. Catalog completeness and freshness still depend on synchronization. A mention can come from earlier reporting on the same URL. Neither a high score nor a low score establishes whether any asset is affected.
