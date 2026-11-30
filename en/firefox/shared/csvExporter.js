// csvExporter.js - Generador CSV compatible RFC 4180
// =============================================

function escapeCsvField(field) {
  if (field === null || field === undefined) return '';
  let str = String(field);
  if (str.includes('"') || str.includes(',') || str.includes('\n') || str.includes('\r')) {
    str = '"' + str.replace(/"/g, '\"\"') + '"';
  }
  return str;
}

/**
 * Genera un string CSV a partir de un array de objetos (findings).
 *
 * @param {Array<Object>} findings - Array de objetos con las propiedades:
 *   - url (string)
 *   - type (string: 'external'|'inline'|'fetch')
 *   - patternName (string)
 *   - match (string)
 *   - context (string)
 *   - severity (string)
 *   - timestamp (string ISO)
 * @returns {{csv: string, blob: Blob}} objeto csv (string) y blob (Blob)
 */
function generateCSV(findings) {
  const headers = ['URL', 'Type', 'Pattern Name', 'Match', 'Context', 'Severity', 'Timestamp', 'Discovery Source'];
  const rows = findings.map(f => {
    const discoverySource = f.source === 'deepia' ? 'deepia' : (f.aiEnriched ? 'regex+deepia' : 'regex');
    return [
      f.url || '',
      f.type || '',
      f.patternName || '',
      f.match || '',
      (f.context || '').substring(0, 200),
      f.severity || '',
      f.timestamp || new Date().toISOString(),
      discoverySource,
    ];
  });
  const csvLines = [
    headers.join(','),
    ...rows.map(row => row.map(escapeCsvField).join(',')),
  ];
  const csvString = csvLines.join('\r\n');
  const blob = new Blob([csvString], { type: 'text/csv;charset=utf-8;' });
  return { csv: csvString, blob };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { generateCSV };
}
