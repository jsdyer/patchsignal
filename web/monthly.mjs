export const days=key=>new Date(Date.UTC(+key.slice(0,4),+key.slice(5),0)).getUTCDate();
export function historyRows(data,kev,measure,scale){
  const counts=new Map();
  for(const row of kev.rows){
    const month=row.added.slice(0,7);
    counts.set(month,(counts.get(month)||0)+1);
  }
  // A saved CISA catalogue cannot describe months after its last check.
  return data.months.filter(r=>measure==='nvd'||(r.month>='2021-11'&&r.month<kev.built.slice(0,7))).map(r=>{
    const total=measure==='nvd'?r.count:counts.get(r.month)||0;
    return {...r,total,value:scale==='total'?total:total/days(r.month)};
  });
}
export function calendarUrl(month){
  return 'https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate='+month+'-01T00:00:00.000&pubEndDate='+month+'-'+days(month)+'T23:59:59.999&resultsPerPage=1&noRejected';
}
export function difference(a,b){
  return {delta:b-a,percent:a===0?null:100*(b-a)/a};
}
