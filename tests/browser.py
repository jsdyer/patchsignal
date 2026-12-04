"""Run after building. External calls are blocked to exercise offline fallbacks."""
from functools import partial
from http.server import SimpleHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from playwright.sync_api import sync_playwright,expect

with ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=Path(__file__).resolve().parents[1]/'dist')) as server,sync_playwright() as p:
    Thread(target=server.serve_forever,daemon=True).start()
    browser=p.chromium.launch()
    for width in [360,1200]:
        page=browser.new_page(viewport=dict(width=width,height=800))
        calls=[]
        errors=[]
        page.on('pageerror',lambda exc:errors.append(str(exc)))
        page.route('https://**/*',lambda route:(calls.append(route.request.url),route.abort()))
        page.goto(f'http://127.0.0.1:{server.server_port}/compare/')
        page.locator('a[href="../#cve=CVE-2026-109619"]').click()
        expect(page.locator('#signals h3')).to_have_text(['CVE-2026-109619','CVE-2026-109618'])
        assert not calls
        page.locator('#signals button').first.click()
        expect(page.locator('#lookup-status')).to_contain_text('Sources checked')
        assert len(calls)==2
        page.locator('[data-case="linux-ipv4"]').click()
        expect(page.locator('#signals h3')).to_have_text('CVE-2026-98432')
        page.locator('#sample-list').click()
        expect(page.locator('#worksheet')).to_be_visible()
        page.locator('#inventory-input').fill('CVE-2099-1234')
        page.locator('#sample-list').click()
        expect(page.locator('#inventory-input')).to_have_value('CVE-2099-1234')
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        assert not errors,errors
        page.close()
    browser.close()
    server.shutdown()
