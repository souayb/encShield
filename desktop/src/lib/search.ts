/**
 * One search rule for every filterable table, so "chrome" or "4312" matches
 * the same way on each page.
 *
 * A row matches when any of its fields contains the query, ignoring case and
 * the surrounding whitespace. An empty query matches everything.
 */
export function matchesSearch(query: string, ...fields: (string | number | null | undefined)[]): boolean {
  const needle = query.trim().toLocaleLowerCase();
  if (!needle) return true;
  return fields.some((field) => field != null && String(field).toLocaleLowerCase().includes(needle));
}

/** True when a non-empty query hides every row of a list that has rows, so the page can say so instead of looking empty. */
export function searchExcludesEveryEntry(query: string, total: number, visible: number): boolean {
  return query.trim() !== "" && total > 0 && visible === 0;
}

/** Web search for an unfamiliar process or program name. */
export function searchOnlineUrl(term: string): string {
  return `https://www.bing.com/search?q=${encodeURIComponent(term)}`;
}
