import os
"""Run after building. External calls are blocked to exercise offline fallbacks."""
from functools import partial
from http.server import SimpleHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from playwright.sync_api import sync_playwright,expect

with ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=Path(__file__).resolve().parents[1]/'dist')) as server,sync_playwright() as p:
    Thread(target=server.serve_forever,daemon=True).start()
    browser=p.chromium.launch(executable_path=os.getenv("CHROME_BIN"))
    for width in [320,1200]:
        page=browser.new_page(viewport=dict(width=width,height=800))
        calls=[]
        errors=[]
        page.on('pageerror',lambda exc:errors.append(str(exc)))
        page.route('https://**/*',lambda route:(calls.append(route.request.url),route.abort()))
        page.goto(f'http://127.0.0.1:{server.server_port}/compare/')
        page.locator('a[href="../#cve=CVE-2026-109619"]').click()
        expect(page.locator('#signals h3')).to_have_text(['CVE-2026-109619','CVE-2026-109618'])
        expect(page.locator('#signals .canada-result strong').first).to_have_text('Canadian notice count unavailable')
        archive=[]
        def canada(route):
            archive.append(route.request.url)
            item=dict(cves=['CVE-2021-44228'],title='Sample Canadian notice',serial='EX-1',updated='2021-12-14',path='/en/alerts-advisories/example')
            route.fulfill(json=dict(checked='2026-12-07T01:00:00Z',notices=[item,{**item,'updated':'2021-12-17','serial':'EX-2'},{**item,'cves':['CVE-2021-442280']}]))
        page.route('**/exploitgraveyard/data/canada.json',canada)
        page.locator('[data-canada="CVE-2021-44228"]').click()
        result=page.locator('#signals .canada-result').first
        expect(result).to_contain_text('2 Canadian notices cite CVE-2021-44228')
        expect(result).to_contain_text('EX-2')
        expect(result.locator('a').first).to_have_attribute('href','https://www.cyber.gc.ca/en/alerts-advisories/example')
        page.locator('#ca-id').fill('CVE-2099-1234')
        page.locator('#ca-form button').click()
        expect(result).to_contain_text('No exact Canadian citation')
        assert len(archive)==1 and '?' not in archive[0]
        assert not calls
        page.locator('[data-canada="CVE-2021-44228"]').click()
        page.locator('#signals button').first.click()
        expect(page.locator('#lookup-status')).to_contain_text('Sources checked')
        expect(page.locator("#live-canada")).to_contain_text("2 Canadian notices")
        assert len(calls)==2
        page.locator('[data-case="linux-ipv4"]').click()
        expect(page.locator('#signals h3')).to_have_text('CVE-2026-98432')
        page.locator('#sample-list').click()
        expect(page.locator('#worksheet')).to_be_visible()
        page.locator('#inventory-input').fill('CVE-2099-1234')
        page.locator('#sample-list').click()
        expect(page.locator('#inventory-input')).to_have_value('CVE-2099-1234')
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        page.locator('#ps-views a').last.click()
        expect(page.locator('#history-content')).to_be_visible()
        assert page.locator('#ps-years button').count() >= 71
        page.locator('#ps-years button[value="2023-01"]').click()
        page.locator('#same-month').click()
        expect(page.locator('#first-month')).to_have_value('2022-01')
        page.select_option('#scale','daily')
        expect(page.locator('#last-count')).to_contain_text('per day')
        page.select_option('#measure','kev')
        expect(page.locator('#receipt')).to_be_hidden()
        page.locator('#peak').click()
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        page.locator('#ps-views a').first.click()
        expect(page.locator('#inventory-input')).to_have_value('CVE-2099-1234')
        assert not errors,errors
        page.close()
    browser.close()
    server.shutdown()
