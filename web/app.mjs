import { cveOf, matchRows, probabilities, advisoryLink, registerCase, caseIds } from './model.mjs?v=4';
import {inventoryMatches, isOpen, reviewStates, worksheetCsv} from './inventory.mjs?v=3';

const $ = id => document.getElementById(id);
const form = $('lookup'), input = form.elements.query;
const percent = new Intl.NumberFormat('en-CA', { style:'percent', maximumFractionDigits:5 });
function probability(value) {
  if (value > 0 && value < .0000001) return '<0.00001%';
  if (value < 1 && value > .9999999) return '>99.99999%';
  return percent.format(value);
}
const count = new Intl.NumberFormat('en-CA');
const pageSize = 25;
let snapshot, catalogueError, state, activeID, currentPage = 0;
const localData = fetch('./kev.json', { signal: AbortSignal.timeout(15000) }).then(async r => {
  if (!r.ok) throw new Error('KEV index unavailable');
  const json = await r.json();
  if (!Array.isArray(json.rows) || !json.rows.length) throw new Error('KEV index is missing rows');
  snapshot = json;
  $('catalogue-count').textContent = count.format(json.rows.length) + ' CVEs';
  $('sources-date').textContent = 'CISA snapshot ' + json.kevDate.slice(0,10) + ' · ' + (json.epssDate ? 'EPSS snapshot ' + json.epssDate : 'EPSS snapshot unavailable');
}).catch(() => {
  catalogueError = true;
  $('catalogue-count').textContent = 'Unavailable';
}).finally(() => {
  renderBrowse();
  if (activeID) fillEvidence(activeID);
});

function node(tag, content, className) {
  const el = document.createElement(tag);
  if (content !== undefined) el.textContent = content;
  if (className) el.className = className;
  return el;
}

function link(text, href) {
  const a = node('a', text);
  a.href = href;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  return a;
}

// Fetch the same public edition for every lookup. The requested ID stays in this tab.
let archive;
function canadianArchive() {
  archive ??= fetch('/exploitgraveyard/data/canada.json', {
    credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(18000)
  }).then(async response => {
    if (!response.ok) throw Error();
    const data = await response.json();
    if (!/^\d{4}-\d\d-\d\dT/.test(data.checked) || !data.notices?.length ||
        !data.notices.every(n => Array.isArray(n.cves) && typeof n.title==='string' && typeof n.serial==='string'
          && /^\d{4}-\d\d-\d\d$/.test(n.updated) && /^\/en\/alerts-advisories\/[a-zA-Z0-9._~%/-]+$/.test(n.path)
          && !n.path.includes('..'))) throw Error();
    return data;
  }).catch(error => { archive=undefined; throw error; });
  return archive;
}

function canadianCard(id) {
  const box=node('section',undefined,'canada-result');
  const title=node('strong','Checking Canadian notices…');
  title.setAttribute('role','status');
  const body=node('div');
  box.append(title,body,link('Search the Canadian notice index →','/exploitgraveyard/?ca='+encodeURIComponent(id)+'&relation=all#ca-view'));
  canadianArchive().then(data=>{
    const found=data.notices.filter(n=>n.cves.includes(id)).sort((a,b)=>b.updated.localeCompare(a.updated));
    title.textContent=found.length===0 ? 'No exact Canadian citation in this edition' :
      count.format(found.length)+' Canadian notice'+(found.length===1?' cites':'s cite')+' '+id;
    body.append(node('small','Cyber Centre index checked '+data.checked.slice(0,10)+' UTC'));
    if(found.length) {
      const latest=found[0];
      const p=node('p','Most recently updated · '+latest.updated+' · ');
      p.append(link(latest.serial+' · '+latest.title,'https://www.cyber.gc.ca'+latest.path));
      body.append(p,node('p','This date belongs to the notice. A citation cannot tell us where the flaw was exploited.'));
    } else body.append(node('p','Some notices name a product without printing its CVE. Check the vendor’s guidance before ruling out exposure.'));
  }).catch(()=>{
    title.textContent='Canadian notice count unavailable';
    body.append(node('p','The saved index could not be read. Try again or check the original archive.'),
      link('Canadian Cyber Centre archive ↗','https://www.cyber.gc.ca/en/alerts-advisories'));
  });
  return box;
}

function status(text, error = false) {
  $('lookup-status').textContent = text;
  $('lookup-status').dataset.error = String(error);
}

function fillEvidence(id) {
  const row = snapshot?.rows.find(r => r.id === id);
  const text = row ? 'Listed in CISA KEV' : snapshot ? 'Outside this KEV snapshot' : 'KEV membership unavailable';
  $('kev-status').textContent = text;
  $('kev-status').classList.toggle('warn', !!row);
  $('cisa-evidence').textContent = row
    ? 'Added ' + row.added + ' · CISA due date ' + row.due + ' · ransomware use ' + (row.ransomware || 'unspecified')
    : snapshot ? 'Catalogue snapshot ' + snapshot.kevDate.slice(0,10) + '. Exploitation may still occur outside the catalogue.' : 'Check the official CISA catalogue for membership.';
  $('cisa-action').textContent = row?.action || '';
}

async function request(url, signal) {
  const response = await fetch(url, {signal: AbortSignal.any([signal, AbortSignal.timeout(16000)]), credentials:'omit'});
  if (!response.ok) throw new Error('HTTP ' + response.status);
  return response.json();
}

function fillRecord(cve, row, code) {
  const cna = cve?.containers?.cna;
  if (cve?.cveMetadata?.cveId !== code) throw new Error('Unexpected CVE record');
  const descriptions = Array.isArray(cna?.descriptions) ? cna.descriptions : cna?.rejectedReasons || [];
  const description = descriptions.find(d => d.lang?.startsWith('en')) || descriptions[0];
  $('cve-title').textContent = cna?.title || row?.name || '';
  $('cve-title').hidden = !$('cve-title').textContent;
  $('description').textContent = cve.cveMetadata.state === 'REJECTED'
    ? 'CVE Program state: REJECTED. ' + (description?.value || '')
    : description?.value || row?.description || 'The CVE Program did not include a description.';
  const products = (Array.isArray(cna?.affected) ? cna.affected : []).slice(0,20).map(info => {
    const versions = (Array.isArray(info.versions) ? info.versions : []).filter(v=>v.status==='affected').slice(0,5).map(v => [
      v.version, v.lessThan ? 'to before ' + v.lessThan : v.lessThanOrEqual ? 'through ' + v.lessThanOrEqual : ''
    ].filter(Boolean).join(' '));
    return node('li', [info.vendor, info.product || info.packageName, versions.join(', ')].filter(Boolean).join(' · ') || 'Product details unspecified');
  });
  const refs = (Array.isArray(cna?.references) ? cna.references : []).slice(0,16).flatMap(ref => {
    const href = advisoryLink(ref.url);
    if (!href) return [];
    const li = node('li');
    li.append(link(ref.name || new URL(href).hostname + ' ↗', href));
    if (ref.tags?.length) li.append(' · ' + ref.tags.join(', '));
    return [li];
  });
  $('products').replaceChildren(...products);
  $('references').replaceChildren(...refs);
  $('affected').hidden = !products.length && !refs.length;
}

function chart(points) {
  const canvas = $('chart');
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const left = 51, right = canvas.width - 16, top = 14, height = 151;
  const first = Date.parse(points[0].day), last = Date.parse(points.at(-1).day);
  const x = day => left + (right - left) * (Date.parse(day) - first) / ((last - first) || 1);
  const y = score => top + height * (1 - score);
  ctx.clearRect(0,0,canvas.width,canvas.height);
  ctx.font = '12px monospace';
  ctx.fillStyle = '#354738';
  for (const p of [0,.25,.50,.75,1]) {
    ctx.fillText(percent.format(p), 5, y(p) + 4);
    ctx.strokeStyle = '#d0d9c7';
    ctx.beginPath(); ctx.moveTo(left,y(p)); ctx.lineTo(right,y(p)); ctx.stroke();
  }
  ctx.strokeStyle = '#2b6646';
  ctx.lineWidth = 3;
  ctx.beginPath();
  for (let i=0; i<points.length; i++) {
    const pt = points[i];
    if (i && Date.parse(pt.day) - Date.parse(points[i-1].day) <= 86400000) ctx.lineTo(x(pt.day), y(pt.score));
    else ctx.moveTo(x(pt.day), y(pt.score));
  }
  ctx.stroke();
  for (const pt of points) {
    ctx.beginPath(); ctx.arc(x(pt.day),y(pt.score),2.6,0,Math.PI*2); ctx.fill();
  }
  ctx.lineWidth = 1;
  ctx.fillText(points[0].day,left,188);
  if (points.length > 1) ctx.fillText(points.at(-1).day,right-76,188);
}

function fillEpss(data, code) {
  const points = probabilities(data, code);
  const last = points.at(-1);
  $('epss-summary').textContent = last ? probability(last.score) + ' probability · ' + percent.format(last.percentile) + ' percentile · ' + last.day : 'FIRST did not return an EPSS score for this CVE.';
  $('history').replaceChildren(...[...points].reverse().map(pt => {
    const row = node('tr');
    row.append(node('td',pt.day),node('td',probability(pt.score)),node('td',percent.format(pt.percentile)));
    return row;
  }));
  $('trend').hidden = !last;
  if (last) chart(points);
}

async function lookup(value) {
  const code = cveOf(value);
  if (!code) { status('Enter a CVE like CVE-2021-44228 or a known nickname such as Log4Shell. Search product names in the catalogue below.', true); return; }
  $('preview').hidden=true;
  state?.abort();
  state = new AbortController();
  const task = state;
  input.value = code;
  $('ca-id').value=code;
  activeID = code;
  history.replaceState(null, '', '#' + new URLSearchParams({ cve: code }));
  $('detail').hidden = false;
  for (const id of ['trend', 'affected', 'cve-title']) $(id).hidden = true;
  $('cve-id').textContent = code;
  $('description').textContent = 'Loading CVE record…';
  $('epss-summary').textContent = 'Loading FIRST EPSS scores…';
  $('live-canada').replaceChildren(canadianCard(code));
  $('record-links').replaceChildren(link('Official CVE record ↗','https://www.cve.org/CVERecord?id=' + code),link('CISA catalogue ↗','https://www.cisa.gov/known-exploited-vulnerabilities-catalog'));
  const story=featured.find(c=>c.ids.includes(code));
  if(story) $('record-links').append(link('Read the notice history','/exploitgraveyard/cases/'+story.slug+'/'));
  fillEvidence(code);
  status('Checking the CVE Program and FIRST EPSS…');
  const [cve, epss] = await Promise.allSettled([
    request('https://cveawg.mitre.org/api/cve/' + code, task.signal),
    request('https://api.first.org/data/v1/epss?' + new URLSearchParams({cve:code,scope:'time-series'}), task.signal),
    localData,
  ]);
  if (task.signal.aborted) return;
  const row = snapshot?.rows.find(r=>r.id===code);
  try {
    if (cve.status === 'rejected') throw cve.reason;
    fillRecord(cve.value, row, code);
  } catch {
    $('description').textContent = row ? 'CVE Program lookup unavailable. CISA summary: ' + row.description : 'CVE Program lookup unavailable or the record is unpublished. Open the official CVE page to check its status.';
  }
  try {
    if (epss.status === 'rejected') throw epss.reason;
    fillEpss(epss.value, code);
  } catch {
    const saved=snapshot?.featuredScores?.[code] ?? row?.score;
    $('epss-summary').textContent = saved ? 'Live scores unavailable · snapshot estimate ' + probability(saved[0]) + ' · ' + snapshot.epssDate : 'Live FIRST EPSS scores unavailable.';
  }
  status('Sources checked. See each panel for coverage.');
}

function renderBrowse() {
  const status = $('browse-status');
  if (!snapshot) {
    status.textContent = catalogueError ? 'Catalogue unavailable. Exact CVE lookup remains available above.' : 'Loading the local CISA catalogue…';
    return;
  }
  const filtered = matchRows(snapshot.rows, $('filter').value, $('priority').value);
  const pages = Math.ceil(filtered.length / pageSize);
  currentPage = Math.min(currentPage, Math.max(0, pages - 1));
  const shown = filtered.slice(currentPage * pageSize, (currentPage + 1) * pageSize);
  status.textContent = shown.length ? count.format(filtered.length) + ' matching KEV entries' : 'No matches in this KEV snapshot. Try a broader product search or a direct CVE lookup.';
  $('rows').replaceChildren(...shown.map(row => {
    const tr = node('tr');
    const button = node('button',row.id);
    button.addEventListener('click',()=>{ lookup(row.id); $('lookup-title').scrollIntoView({block:'start'}); input.focus({preventScroll:true}); });
    const name = node('td');
    name.append(button,node('span',row.vendor + ' · ' + row.product,'vendor'));
    tr.append(name,node('td',row.score ? probability(row.score[0]) : 'Unavailable'),node('td',row.added));
    return tr;
  }));
  $('browse-table').hidden = !shown.length;
  $('pagination').hidden = pages < 2;
  $('page').textContent = 'Page ' + (currentPage + 1) + ' of ' + pages;
  $('previous').disabled = currentPage === 0;
  $('next').disabled = currentPage + 1 >= pages;
}
const featured = [...document.querySelectorAll('[data-case]')].map(button => {
  const {name, case:slug, ids:raw, aliases} = button.dataset;
  const ids = raw.split(' ');
  registerCase([name,slug,...aliases.split('|')],ids);
  button.addEventListener('click',()=>preview(ids[0]));
  return {name,slug,ids};
});
function savedCard(id) {
  const card = node('article',undefined,'signal stack');
  const row = snapshot?.rows.find(r=>r.id===id);
  const score = snapshot?.featuredScores?.[id] ?? row?.score;
  card.append(node('h3',id),node('p',!snapshot?'CISA data unavailable':row?'CISA listed this on '+row.added:
    'Outside the '+snapshot.kevDate.slice(0,10)+' CISA edition. Exploitation remains possible.'));
  if (score) {
    const bar = node('meter');
    bar.max=1; bar.value=score[0]; bar.setAttribute('aria-label','30-day probability, 0 to 100%');
    card.append(node('p','30-day EPSS · '+probability(score[0])+' · '+snapshot.epssDate),bar);
  } else card.append(node('p','No saved score. Try a live lookup.'));
  const open = node('button','Look up versions and recent scores','primary');
  open.type='button';
  open.onclick=()=>{lookup(id);form.scrollIntoView({block:'start'});input.focus({preventScroll:true});};
  card.querySelector('h3').after(canadianCard(id));
  card.append(open);
  return card;
}
function checkCanada(value) {
  const id=cveOf(value);
  $('ca-error').textContent=id?'':'Enter a full CVE number, for example CVE-2021-44228.';
  if(!id){$('ca-id').focus();return;}
  $('ca-id').value=id;
  preview(id);
}
$('ca-form').hidden=false;
$('ca-form').onsubmit=event=>{event.preventDefault();checkCanada($('ca-id').value);};
for(const button of document.querySelectorAll('[data-canada]')) button.onclick=()=>checkCanada(button.dataset.canada);

async function preview(id,update=true) {
  const item=featured.find(c=>c.ids.includes(id));
  state?.abort();
  activeID=null;
  $('detail').hidden=true;
  input.value=id;
  $('ca-id').value=id;
  if(update) history.replaceState(null,'','#cve='+id);
  $('preview-title').textContent=item?.name || id;
  $('signals').replaceChildren(node('p','Reading the saved catalogue…'));
  $('case-links').replaceChildren(item?link('Read the notice history','/exploitgraveyard/cases/'+item.slug+'/'):
    link('Search Canadian notices','/exploitgraveyard/?ca='+id),link('Compare named cases','./compare/'));
  $('preview').hidden=false;
  $('preview').focus({preventScroll:true});
  $('preview').scrollIntoView({block:'start'});
  status('Choose a live lookup above or enter another identifier.');
  await localData;
  if(input.value!==id || activeID) return;
  const ids=[id,...(item?.ids||[]).filter(x=>x!==id)];
  $('signals').replaceChildren(...ids.map(savedCard));
}
form.addEventListener('submit',event=>{
  event.preventDefault();
  const ids=caseIds(input.value);
  if(ids.length>1) preview(ids[0]);
  else lookup(input.value);
});
for (const id of ['filter','priority']) $(id).addEventListener('input',()=>{currentPage=0;renderBrowse();});
$('previous').addEventListener('click',()=>{if(currentPage){currentPage--;renderBrowse();}});
$('next').addEventListener('click',()=>{currentPage++;renderBrowse();});
const shared = new URLSearchParams(location.hash.slice(1)).get('cve');
if (shared && cveOf(shared)) preview(cveOf(shared),false);

let shortlist = [];
const dispositions = new Map();

function updateWorksheet() {
  const open = shortlist.filter(({id}) => isOpen(dispositions.get(id)));
  const visible = $('open-only').checked ? open : shortlist;
  $('worksheet-summary').textContent = `${open.length} open of ${shortlist.length} identifiers · showing ${visible.length}`;
  $('inventory-rows').replaceChildren(...visible.map(({id, kev}) => {
    const tr = node('tr');
    const identity = node('td');
    const investigate = node('button', id);
    investigate.type = 'button';
    investigate.addEventListener('click', () => {
      lookup(id);
      $('detail').scrollIntoView({block:'start'});
    });
    identity.append(investigate, node('span', kev ? 'CISA KEV' : 'Outside this snapshot', 'vendor'));
    const review = node('td');
    const select = node('select');
    select.setAttribute('aria-label', 'Review status for ' + id);
    select.append(...reviewStates.map(state => new Option(state, state)));
    select.value = dispositions.get(id) ?? reviewStates[0];
    select.addEventListener('change', () => {
      dispositions.set(id, select.value);
      const removed = $('open-only').checked && !isOpen(select.value);
      updateWorksheet();
      const next = Array.from($('inventory-rows').querySelectorAll('select'));
      const focus = removed ? next[0] : next.find(el => el.getAttribute('aria-label') === select.getAttribute('aria-label'));
      (focus ?? $('open-only')).focus();
    });
    review.append(select);
    tr.append(identity, node('td', kev ? kev.vendor + ' · ' + kev.product : '—'),
      node('td', kev?.due ?? '—'), node('td', kev?.action || 'Review vendor guidance for the installed version.'), review);
    return tr;
  }));
}

$('inventory-form').addEventListener('submit', async event => {
  event.preventDefault();
  await localData;
  try {
    if (!snapshot) throw Error('The KEV snapshot could not load. Retry after reloading the page.');
    shortlist = inventoryMatches($('inventory-input').value, snapshot.rows);
    const ids = new Set(shortlist.map(match => match.id));
    for (const id of dispositions.keys()) if (!ids.has(id)) dispositions.delete(id);
    const listed = shortlist.filter(match => match.kev).length;
    $('inventory-status').textContent = `${listed} of ${shortlist.length} identifiers appear in CISA KEV (${snapshot.kevDate.slice(0, 10)}). Check the vendor advisory for the installed version, including IDs outside KEV.`;
    $('worksheet').hidden = false;
    updateWorksheet();
  } catch (error) {
    $('inventory-status').textContent = error.message;
    shortlist = [];
    $('worksheet').hidden = true;
    $('inventory-rows').replaceChildren();
  }
});

$('open-only').addEventListener('change', updateWorksheet);
$('export-worksheet').addEventListener('click', () => {
  if (!shortlist.length) return;
  const edition = snapshot.kevDate.slice(0, 10);
  const csv = worksheetCsv(shortlist, dispositions, edition);
  const url = URL.createObjectURL(new Blob([csv], {type: 'text/csv;charset=utf-8'}));
  const download = document.createElement('a');
  download.href = url;
  download.download = 'patch-review-' + edition + '.csv';
  document.body.append(download);
  download.click();
  download.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

$('sample-list').addEventListener('click',()=>{
  if ($('inventory-input').value.trim() || shortlist.length) {
    $('sample-hint').textContent='Your shortlist is still here. Open the example in a fresh tab to keep your decisions.';
    $('sample-hint').append(' ',link('Open a fresh worksheet','./#inventory'));
    return;
  }
  $('inventory-input').value=featured.slice(0,5).flatMap(c=>c.ids).join('\n');
  $('sample-hint').textContent='Example loaded. Open a row to investigate, or change its review status and export the worksheet.';
  $('inventory-form').requestSubmit();
});
