"""Render daily comparisons even when the live lookup APIs are unavailable."""
from html import escape as h

def score(value):
    if value is None:
        return '<span>Score unavailable</span>'
    pct=value[0]*100
    return f'<meter min="0" max="100" value="{pct}" aria-label="30-day EPSS probability"></meter> {pct:.5f}%'


def render(out,cases,snapshot,scores):
    listed={r['id']:r for r in snapshot['rows']}
    rows=[]
    for case in cases:
        name=h(case['name'])
        slug=h(case['slug'])
        for code in case['ids']:
            kev=listed.get(code)
            evidence='Listed '+kev['added'] if kev else 'Outside this edition'
            rows.append(f"""<article class="comparison"><h2><a href="../#cve={code}">{name} · {code}</a></h2>
            <div>{score(scores.get(code))}</div><p>CISA · {evidence}</p>
            <a href="/exploitgraveyard/cases/{slug}/">Read the notice history</a></article>""")
    day=snapshot['epssDate'] or 'unavailable'
    directory=out/'compare'
    directory.mkdir()
    (directory/'index.html').write_text(f"""<!doctype html><html lang="en-CA"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Compare familiar CVEs by exploitation evidence and EPSS · Patch Signal</title>
    <meta name="description" content="Compare php2shell, Linux kernel issues, Log4Shell and other named vulnerabilities. Check daily FIRST estimates alongside CISA listing dates.">
    <link rel="canonical" href="https://coolcode.ca/patchsignal/compare/"><link rel="stylesheet" href="../style.css">
    <script defer src="/assets/tool-metrics.js" referrerpolicy="no-referrer"></script></head>
    <body><header class="mast"><nav class="wrap nav"><a href="../">Patch Signal</a><a href="/exploitgraveyard/cases/">Notice histories</a></nav></header>
    <main class="wrap stack"><h1 class="compact">Which bugs still score highly?</h1>
    <p>Pick a name to check product versions. Each bar runs from 0 to 100% and shows FIRST’s estimated chance of exploitation activity in the next 30 days. Your own exposure depends on your software, configuration and updates.</p>
    <p><a href="https://www.first.org/epss/">FIRST EPSS</a> · {day}. <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA’s catalogue</a> · {h(snapshot['kevDate'][:10])}. Listing documents known exploitation. An absent entry or a low estimate cannot establish safety.</p>
    <div class="grid">{''.join(rows)}</div><p><a href="../#inventory">Review a shortlist</a> · <a href="/about/#our-commitments">How CoolCode works</a></p></main></body></html>""")
    # Keep the names in the HTML so the same configuration drives the buttons and search.
    buttons=''.join(f"""<button type="button" data-case="{h(c['slug'])}" data-name="{h(c['name'])}" data-aliases="{h('|'.join(c['aliases']))}" data-ids="{' '.join(c['ids'])}">{h(c['name'])}</button>""" for c in cases)
    home=out/'index.html'
    home.write_text(home.read_text().replace('<!-- examples -->',buttons))
