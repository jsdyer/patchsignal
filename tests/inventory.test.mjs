import test from 'node:test';import assert from 'node:assert/strict';
import {inventoryMatches} from '../web/inventory.mjs';
test('deduplicates identifiers in mixed text and distinguishes unlisted from known exploited',()=>{
 const row={id:'CVE-2021-44228',vendor:'Apache'};
 const result=inventoryMatches('log: cve-2021-44228, CVE-2021-44228 and CVE-2099-9999',[row]);
 assert.deepEqual(result,[{id:row.id,kev:row},{id:'CVE-2099-9999',kev:null}]);
 assert.throws(()=>inventoryMatches('nothing',[]));
});

import {isOpen, reviewStates, worksheetCsv} from '../web/inventory.mjs';

test('open worksheet includes unscheduled and scheduled work only', () => {
  assert.deepEqual(reviewStates.filter(isOpen), ['Needs review', 'Update scheduled']);
  assert.equal(isOpen(undefined), true);
});

test('full CSV preserves unlisted and completed rows with an explicit source edition', () => {
  const kev = {id: 'CVE-2021-44228', vendor: '=formula', product: 'example',
    added: '2021-12-10', due: '2021-12-24', action: 'See "advisory", then update.'};
  const rows = inventoryMatches('CVE-2021-44228 and CVE-2099-9999', [kev]);
  const csv = worksheetCsv(rows, new Map([[kev.id, 'Remediated']]), '2026-12-01');
  assert.match(csv, /"CVE-2021-44228","Remediated","Listed","'=formula"/);
  assert.match(csv, /"2021-12-24","See ""advisory"", then update.","2026-12-01"/);
  assert.match(csv, /"CVE-2099-9999","Needs review","Not listed in this snapshot","","","","","","2026-12-01"/);
  assert.equal(csv.trimEnd().split('\r\n').length, 3);
});

import {registerCase,caseIds,cveOf,matchRows} from '../web/model.mjs';
test('a shared nickname finds both identifiers and leaves exact searches precise',()=>{
 const ids=['CVE-2099-1234','CVE-2099-1235'];
 registerCase(['Example pair'],ids);
 assert.deepEqual(caseIds('example-pair'),ids);
 const rows=ids.map(id=>({id,added:'2099-01-01'}));
 assert.equal(matchRows(rows,'Example pair','recent').length,2);
 assert.equal(matchRows(rows,ids[1],'recent').length,1);
 assert.equal(cveOf('unrecognised'),null);
});
