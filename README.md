# Patch Signal

Investigate a public CVE through official CVE Program records and FIRST EPSS scores. The catalogue view is limited to CISA's known-exploited vulnerabilities and can filter by product, score threshold, or ransomware flag. A standalone lookup works for a CVE outside that catalogue. Lookup nicknames are a small curated set.

<!-- coolcode:guide -->
In Publication history, pick two months and compare daily averages. Switch to CISA to see when records entered its catalogue. Try Log4Shell to count Canadian notices that print its CVE and open the most recently updated notice. Pick php2shell to compare both identifiers. The saved cards show known exploitation and a dated 30-day estimate. Open a live lookup for affected versions, or follow the notice history in Exploit Graveyard. Try the sample worksheet to review several bugs and export decisions.
<!-- /coolcode:guide -->

The Canadian check downloads the public English notice index from /exploitgraveyard/data/canada.json once per tab on first use. The same file serves every CVE. Matching happens locally, including when a saved or live result is displayed. A missing identifier and an unavailable index have separate messages. An update date can follow original publication. A citation cannot identify Canadian victims.

[Search Canadian notices in The Exploit Graveyard](https://coolcode.ca/exploitgraveyard/).

```sh
python3 scripts/build.py
python3 -m http.server --directory dist 8080
```

The build downloads CISA's [official CC0 KEV mirror](https://github.com/cisagov/kev-data) and the [FIRST EPSS daily data](https://www.first.org/epss/data), then retains scores for catalogue entries and named examples. EPSS data is attributed to FIRST and distributed under the licence documented at the source. Build-time EPSS download failure leaves score cells unavailable, with live lookup still supported. Refresh the static catalogue daily in GitHub Actions.

The browser sends exact CVE identifiers to the CVE Program and FIRST APIs. EPSS estimates the probability of attempted exploitation in the following 30 days. Scores, CISA confirmation, vendor affected-version ranges and product deployment context answer different questions. A CISA due date is displayed as published.


## Publication history

[Explore closed months since 2021](https://coolcode.ca/patchsignal/?view=history). Select the largest month or any calendar cell, compare a year earlier, change to daily averages, or export the monthly series. The two sources measure different events. A publication count cannot measure the number of attacks.

Each Monday, publications.yml refreshes recent months and rotates through older counts on the [NVD API](https://nvd.nist.gov/developers/vulnerabilities). The optional NVD_API_KEY stays in Actions. If declined, the job warns and uses the public rate. Only aggregate non-rejected totals are stored. The everyday Pages build reads months.json and dates from the CISA snapshot. Individual cells carry their own check dates.

## Named comparisons

Edit `cases.json` to add names, aliases, identifiers and the matching Exploit Graveyard case slug. Keep paired identifiers together. The daily build generates the buttons, [score comparison](https://coolcode.ca/patchsignal/compare/) and sitemap. Push to main for Pages publication. Run `node --test tests/*.test.mjs` and, with Playwright and Chromium installed, `python3 tests/browser.py` after building. Saved cards and shared links need no live API calls. Choosing an individual live lookup sends the identifier to the stated providers.

## Review a private shortlist

The [patch review guide](https://coolcode.ca/patchsignal/patch-review/) links official vendor update finders and explains CISA's federal agency due dates. Match a shortlist, then choose Needs review, Update scheduled, Remediated or Not applicable per ID. Open-work filtering keeps the first two statuses. Rechecking a revised list retains decisions on IDs still present. Download the CSV before reloading or closing the tab. All rows are exported, including unlisted IDs and rows hidden by the filter. No local or server storage is used for this worksheet.

The offline worksheet logic is covered by `node --test tests/*.test.mjs`. The daily build also writes a project sitemap from the static HTML routes.

<!-- schedule-reliability -->
## Schedule reliability

GitHub Actions schedules refreshes through [pages.yml](.github/workflows/pages.yml) and [publications.yml](.github/workflows/publications.yml). GitHub can disable public schedules after 60 days of inactivity. The weekly [schedule guard](.github/workflows/schedule-guard.yml) asks GitHub to keep the listed workflows and the guard itself enabled. It can restore workflows disabled for inactivity, respects manual disables and never collects data.

The [CoolCode VPS watchdog](https://github.com/jsdyer/jsdyer.github.io/tree/main/services/refresh-watchdog) checks the central registry every five minutes. With GitHub App access, it can request an overdue run through GitHub Actions after a grace period. A dispatch alone does not confirm publication. Compare the [run history](https://github.com/jsdyer/patchsignal/actions) with the published timestamps in the [target list](https://github.com/jsdyer/jsdyer.github.io/blob/main/services/refresh-watchdog/targets.json).
<!-- /schedule-reliability -->
