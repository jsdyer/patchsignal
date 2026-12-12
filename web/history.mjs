import {historyRows,difference,calendarUrl,days} from './monthly.mjs';
const $=id=>document.getElementById(id);
const params=new URLSearchParams(location.search), first=$('first-month'),last=$('last-month'),measure=$('measure'),scale=$('scale');
let saved,kev,rows,busy;
const fmt=(v,d=0)=>v.toLocaleString('en-CA',{maximumFractionDigits:d});
const label=m=>new Date(m+'-01T12:00:00Z').toLocaleString('en-CA',{month:'short',year:'numeric',timeZone:'UTC'});
const make=(tag,text,cls='')=>{const e=document.createElement(tag);e.textContent=text;e.className=cls;return e};
function draw(){
  const a=rows.find(x=>x.month===first.value),b=rows.find(x=>x.month===last.value);
  const daily=scale.value==='daily';
  const count=v=>fmt(v,daily?2:0)+(daily?' per day':'');
  $('first-count').textContent=count(a.value);$('last-count').textContent=count(b.value);
  const {delta,percent}=difference(a.value,b.value);
  $('change').textContent=delta===0?'The two readings are equal.':label(b.month)+' had '+count(Math.abs(delta))+(delta>0?' more':' fewer')+' than '+label(a.month)+(percent==null?'': ' ('+fmt(Math.abs(percent),1)+'% '+(delta>0?'higher':'lower')+')')+'.';
  const share=new URLSearchParams({view:'history',measure:measure.value,scale:scale.value,from:first.value,to:last.value});
  $('share-period').href='?'+share;
  history.replaceState(null,'','?'+share);
  $('ps-vintage').textContent=measure.value==='nvd'?'NVD totals checked on '+a.checked+' and '+b.checked+' respectively.':'CISA release '+kev.kevDate.slice(0,10)+'.';
  $('receipt').hidden=measure.value!=='nvd';$('receipt').href=calendarUrl(b.month);
  for(const cell of $('ps-years').querySelectorAll('button'))cell.setAttribute('aria-pressed',String([first.value,last.value].includes(cell.value)));
}
function grid(from,to){
  rows=historyRows(saved,kev,measure.value,scale.value);
  const lookup=new Map(rows.map(r=>[r.month,r]));
  for(const [input,selection,backup] of [[first,from,rows.at(-13)||rows[0]],[last,to,rows.at(-1)]]){
    input.replaceChildren(...rows.map(r=>new Option(label(r.month),r.month)));
    input.value=lookup.has(selection)?selection:backup.month;
  }
  $('population').textContent=measure.value==='nvd'?'Public records by publication date, excluding rejections.':'Records added to the US known-exploited catalogue that month. Some were originally published much earlier.';
  const max=Math.max(1,...rows.map(r=>r.value)),panel=$('ps-years');panel.replaceChildren(make('span',''));
  panel.firstChild.className='month';
  for(let i=1;i<=12;i++)panel.append(make('span',label('2020-'+String(i).padStart(2,'0')).slice(0,3),'month'));
  for(const year of new Set(rows.map(r=>r.month.slice(0,4)))){
    panel.append(make('b',year,'year'));
    for(let i=1;i<=12;i++){
      const m=year+'-'+String(i).padStart(2,'0'),r=lookup.get(m);
      if(!r){panel.append(make('span','–','void'));continue}
      const cell=make('button',r.value>=10000?fmt(r.value/1000,1)+'k':fmt(r.value));
      cell.value=m;cell.dataset.month=label(m).slice(0,3);
      cell.dataset.level=Math.min(4,Math.floor(5*r.value/max));
      cell.title=label(m)+' · '+fmt(r.value,2)+(scale.value==='daily'?' per day':'');cell.setAttribute('aria-label',cell.title);
      cell.onclick=()=>{last.value=m;draw()};panel.append(cell);
    }
  }
  draw();
}
function changeMeasure(){grid(first.value,last.value)}
async function load(){
  const fetchJson=async f=>{const r=await fetch(f);if(!r.ok)throw Error();return r.json()};
  try{
    [saved,kev]=await Promise.all(['months.json','kev.json'].map(fetchJson));
    if(!saved.months?.length||!kev.rows?.length)throw Error();
    $('history-status').textContent='Through '+label(saved.latest)+' · Checked '+saved.checked.slice(0,10)+' UTC';
    $('history-content').hidden=false;
    measure.value=params.get('measure')==='kev'?'kev':'nvd';
    scale.value=params.get('scale')==='daily'?'daily':'total';
    if(!$('history-view').hidden)grid(params.get('from'),params.get('to'));
  }catch{
    saved=null;$('history-content').hidden=true;
    const b=make('button','Try again');b.onclick=()=>{busy=load()};
    $('history-status').replaceChildren('The monthly results could not be loaded. ',b);
  }
}
for(const elem of [first,last])elem.onchange=draw;
scale.onchange=measure.onchange=changeMeasure;
$('peak').onclick=()=>{last.value=rows.reduce((a,b)=>a.value>=b.value?a:b).month;draw()};
$('same-month').onclick=()=>{
  let i=rows.findIndex(r=>r.month===last.value);
  if(i<12)i+=12;
  if(i>=rows.length)return;
  first.value=rows[i-12].month;last.value=rows[i].month;draw()
};
$('shuffle').onclick=()=>{const n=Math.floor(Math.random()*rows.length);first.value=rows[n].month;last.value=rows[(n+1+Math.floor(Math.random()*(rows.length-1)))%rows.length].month;draw()};
$('save-months').onclick=()=>{
  const csv=['month,'+(measure.value==='nvd'?'NVD_publications':'CISA_catalogue_additions')+',per_calendar_day,checked_utc',...rows.map(r=>[r.month,r.total,(r.total/days(r.month)).toFixed(3),measure.value==='nvd'?r.checked:kev.built.slice(0,10)].join(','))].join('\r\n');
  const a=document.createElement('a');a.download=measure.value+'-months.csv';a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
};
const tabs=[...$('ps-views').querySelectorAll('a')];
function show(on){
  $('checker').hidden=on;$('history-view').hidden=!on;
  tabs.forEach((t,i)=>i===Number(on)?t.setAttribute('aria-current','page'):t.removeAttribute('aria-current'));
  if(!on)return;
  if(!busy)busy=load();
  else if(saved)grid(first.value,last.value);
}
tabs.forEach((t,i)=>t.addEventListener('click',e=>{
  if(e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||e.button!==0)return;
  e.preventDefault();history.replaceState(null,'',t.getAttribute('href'));show(i===1);
}));
show(params.get('view')==='history');
