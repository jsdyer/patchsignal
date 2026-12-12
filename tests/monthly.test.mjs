import {test} from 'node:test';
import assert from 'node:assert/strict';
import {historyRows,calendarUrl,difference} from '../web/monthly.mjs';
const data={months:[{month:'2021-06',count:300},{month:'2024-02',count:290},{month:'2024-03',count:310},{month:'2024-04',count:300}]};
const kev={rows:[{added:'2024-02-20'},{added:'2024-02-14'}],built:'2024-04-01'};
test('leap months use actual days',()=>{
  assert.equal(historyRows(data,kev,'nvd','daily')[1].value,10);
  assert.match(calendarUrl('2024-02'),/02-29T23:59:59.999/);
});
test('published and added are distinct, exclude uncovered CISA months',()=>{
  assert.deepEqual(historyRows(data,kev,'kev','total').map(r=>r.total),[2,0]);
  assert.equal(difference(0,2).percent,null);
});
