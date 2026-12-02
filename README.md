# Patch Signal

Investigate a public CVE through official CVE Program records and FIRST EPSS scores. The catalogue view is limited to CISA's known-exploited vulnerabilities and can filter by product, score threshold, or ransomware flag. A standalone lookup works for a CVE outside that catalogue. Lookup nicknames are a small curated set.

<!-- coolcode:guide -->
Match up to 250 distinct CVEs against the saved CISA catalogue, record which updates need review and export the full worksheet as CSV. Review statuses stay in this tab. Open a CVE individually for affected-version records and FIRST EPSS estimates.
<!-- /coolcode:guide -->

[Search Canadian notices in The Exploit Graveyard](https://coolcode.ca/exploitgraveyard/).

```sh
python3 scripts/build.py
python3 -m http.server --directory dist 8080
```

The build downloads CISA's [official CC0 KEV mirror](https://github.com/cisagov/kev-data) and the [FIRST EPSS daily data](https://www.first.org/epss/data), then retains only the latter's matching scores. EPSS data is attributed to FIRST and distributed under the licence documented at the source. Build-time EPSS download failure leaves score cells unavailable, with live lookup still supported. Refresh the static catalogue daily in GitHub Actions.

The browser sends exact CVE identifiers to the CVE Program and FIRST APIs. EPSS estimates the probability of attempted exploitation in the following 30 days. Scores, CISA confirmation, vendor affected-version ranges and product deployment context answer different questions. A CISA due date is displayed as published.


## Review a private shortlist

The [patch review guide](https://coolcode.ca/patchsignal/patch-review/) links official vendor update finders and explains CISA's federal agency due dates. Match a shortlist, then choose Needs review, Update scheduled, Remediated or Not applicable per ID. Open-work filtering keeps the first two statuses. Rechecking a revised list retains decisions on IDs still present. Download the CSV before reloading or closing the tab. All rows are exported, including unlisted IDs and rows hidden by the filter. No local or server storage is used for this worksheet.

The offline worksheet logic is covered by `node --test tests/*.test.mjs`. The daily build also writes a project sitemap from the static HTML routes.

<!-- schedule-reliability -->
## Schedule reliability

Public GitHub repositories can have scheduled workflows disabled after 60 days of inactivity. A separate weekly [schedule guard](.github/workflows/schedule-guard.yml) calls GitHub's enable-workflow API for an explicit list of refresh workflows and itself. It can restore workflows disabled for inactivity, preserves manually disabled workflows, and runs independently of collection failures.

This is an interim mitigation, not a scheduling guarantee: GitHub does not document active-workflow renewal as a permanent exemption, and scheduled runs can be delayed or dropped. A scheduler on our own Linux server is the planned independent trigger. The guard does not collect data, create dummy commits, or change source/check timestamps; successful collection and published data freshness still need monitoring.
<!-- /schedule-reliability -->
