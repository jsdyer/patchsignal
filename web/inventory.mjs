export function inventoryMatches(text, rows) {
  const ids = [...new Set(text.toUpperCase().match(/\bCVE-\d{4}-\d{4,19}\b/g) || [])];
  if (!ids.length) throw Error('Paste CVE identifiers, for example CVE-2021-44228.');
  if (ids.length > 250) throw Error('Compare up to 250 distinct CVEs at once.');
  const index = new Map(rows.map(row => [row.id, row]));
  return ids.map(id => ({id, kev: index.get(id) || null})).sort((a, b) =>
    Number(Boolean(b.kev)) - Number(Boolean(a.kev)) || a.id.localeCompare(b.id));
}

export const reviewStates = ['Needs review', 'Update scheduled', 'Remediated', 'Not applicable'];

export function isOpen(state) {
  return state !== 'Remediated' && state !== 'Not applicable';
}

function csvCell(value) {
  let text = String(value ?? '');
  if (/^\s*[=+@-]/.test(text) || /^[\t\r\n]/.test(text)) text = "'" + text;
  return '"' + text.replaceAll('"', '""') + '"';
}

export function worksheetCsv(matches, states, edition) {
  const header = ['CVE', 'Review status', 'CISA KEV membership', 'Vendor', 'Product',
    'Date added', 'CISA agency due date', 'CISA required action', 'CISA catalogue release'];
  const rows = matches.map(({id, kev}) => [id, states.get(id) ?? reviewStates[0],
    kev ? 'Listed' : 'Not listed in this snapshot', kev?.vendor, kev?.product, kev?.added,
    kev?.due, kev?.action, edition]);
  return [header, ...rows].map(row => row.map(csvCell).join(',')).join('\r\n') + '\r\n';
}
