// A calendar date (YYYY-MM-DD) as the person using the app sees it on their own device.
// toISOString() gives the UTC date instead, which in Sri Lanka is still "yesterday"
// between midnight and 5:30 AM.
export function localDateStr(date: Date = new Date()): string {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}
