import unittest
from datetime import date
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import publications as p
from urllib.parse import unquote
from contextlib import redirect_stdout
from io import StringIO

class Monthly(unittest.TestCase):
    def test_closed_months(self):
        self.assertEqual(p.months(date(2021,3,31)),['2021-01','2021-02'])
        self.assertIn('2024-02-29T23:59:59.999',unquote(p.query('2024-02')))
        self.assertIn('&noRejected',p.query('2024-02'))
    def test_only_counts(self):
        doc=dict(version='2.0',totalResults=1458,startIndex=0,resultsPerPage=1,vulnerabilities=[{'example':'discard'}])
        self.assertEqual(p.count(doc),1458)
        for n in ['1',-1,False,None]:
            with self.assertRaises(ValueError):p.count(dict(doc,totalResults=n))
    def test_missing_backfill_recheck_failure(self):
        day=date(2026,1,3)
        with redirect_stdout(StringIO()):
            d=p.collect({},day,lambda m:123,lambda t:None)
            self.assertEqual(d['count'],60)
            d['months'].pop(8)
            new=p.collect(d,day,lambda m:124,lambda t:None)
            self.assertEqual(new['count'],60)
            self.assertEqual(new['months'][8]['count'],124)
            self.assertEqual(new['months'][-1]['count'],124)
            self.assertLess(new['refreshed'],10)
            with self.assertRaises(ValueError):p.collect(new,day,lambda m:0,lambda t:None)
            self.assertEqual(new['months'][-1]['count'],124)
