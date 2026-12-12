"""Retain only NVD monthly counts. No product names, CVE details or submissions."""
import calendar
from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, Request

BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
TARGET = Path(__file__).resolve().parents[1] / 'web/months.json'
FIRST = '2021-01'
NOTICE = 'This product uses data from the NVD API but is not endorsed or certified by the NVD.'


def months(today):
    return [f'{y:04}-{m:02}' for y in range(2021, today.year+1)
            for m in range(1,13) if (y,m) < (today.year,today.month)]


def query(month):
    day = date.fromisoformat(month+'-01')
    last = calendar.monthrange(day.year, day.month)[1]
    return BASE + '?' + urlencode(dict(pubStartDate=month+'-01T00:00:00.000',
                                      pubEndDate=f'{month}-{last:02}T23:59:59.999',
                                      resultsPerPage=1)) + '&noRejected'


def count(data):
    value = data.get('totalResults')
    if (type(value) is not int or not 1 <= value <= 1000000 or data.get('startIndex') != 0
            or data.get('version') != '2.0' or data.get('resultsPerPage') != 1):
        raise ValueError('Invalid monthly response')
    return value


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kw):
        return None


class AuthUnavailable(Exception):
    pass


def read_count(month, key):
    headers={'User-Agent':'CoolCode monthly statistics (+https://coolcode.ca/patchsignal/)'}
    if key:
        headers['apiKey']=key
    request = Request(query(month), headers=headers)
    for attempt in range(3):
        try:
            with build_opener(NoRedirect()).open(request,timeout=45) as r:
                return count(json.loads(r.read(1000001)))
        except HTTPError as e:
            print('NVD HTTP',e.code,month,flush=True)
            if key and e.code in (400,401,403,404):
                label=e.headers.get('message','').lower()
                if 'key' in label:
                    print('NVD key status:', 'not activated' if 'activat' in label else 'invalid' if 'invalid' in label else 'key error',flush=True)
                raise AuthUnavailable
            if e.code in (400,401,403,404):break
        except (OSError,ValueError,TypeError,AttributeError):
            print('No valid result',month,flush=True)
        time.sleep(12*(attempt+1))
    raise RuntimeError('Monthly count unavailable. Retaining last checked edition.')


def collect(previous, today, lookup, pause=time.sleep):
    # Each weekly run rechecks the recent quarter and a rotating twelfth of history.
    current = months(today)
    old = {row['month']:row for row in previous.get('months',[])}
    rows = []
    refreshed = 0
    for i, month in enumerate(current):
        row = old.get(month)
        if not row or i>=len(current)-3 or i%12==(today.toordinal()//7)%12:
            if refreshed:pause(6.1)
            value = lookup(month)
            row = dict(month=month,count=value,checked=today.isoformat())
            refreshed += 1
            print('NVD monthly total',month,value,flush=True)
        if (set(row)!={'month','checked','count'} or type(row['count']) is not int
                or not 0<row['count']<=1000000 or date.fromisoformat(row['checked'])>today):
            raise ValueError('Unexpected data')
        rows.append(row)
    return dict(source=BASE, notice=NOTICE, first=FIRST, latest=current[-1], months=rows,
                count=len(rows), refreshed=refreshed)


if __name__=='__main__':
    key=os.environ.get('NVD_API_KEY','').strip()
    def fetch(month):
        global key
        try:
            return read_count(month,key)
        except AuthUnavailable:
            print('::warning::NVD declined the authenticated request. Switching to the public count endpoint at the public rate.',flush=True)
            key=''
            time.sleep(7)
            return read_count(month,key)
    saved=json.loads(TARGET.read_text()) if TARGET.exists() else {}
    result=collect(saved,datetime.now(timezone.utc).date(),fetch)
    print('Access used:', 'authenticated' if key else 'public',flush=True)
    result['checked']=datetime.now(timezone.utc).isoformat(timespec='seconds')
    TARGET.write_text(json.dumps(result,indent=2)+'\n')
