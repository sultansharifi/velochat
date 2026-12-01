// History paging for the v1 chat window.
//
// The chat used to request `order by created_date asc limit 100`, i.e. the
// OLDEST 100 messages, so once a conversation passed 100 messages new ones
// never appeared. These helpers load the newest page first and older pages on
// demand (cursor = created_date of the oldest loaded message), and merge pages
// without losing optimistic "temp-" messages or older pages already loaded.

export const PAGE_SIZE = 100;

const isTemp = (m) => typeof m?.id === 'string' && m.id.startsWith('temp-');

function byTime(a, b) {
  const ta = new Date(a.created_date || 0).getTime();
  const tb = new Date(b.created_date || 0).getTime();
  if (ta !== tb) return ta - tb;
  // Temps always after real messages with the same timestamp.
  if (isTemp(a) !== isTemp(b)) return isTemp(a) ? 1 : -1;
  return String(a.id).localeCompare(String(b.id));
}

// Server rows come newest-first; the window shows oldest-first.
export function toChronological(rowsNewestFirst) {
  return [...(rowsNewestFirst || [])].reverse();
}

// Merge a freshly fetched page (any position in history) into the current
// list. Server rows win over local copies with the same id. Each optimistic
// temp message is dropped once ONE matching server row (same sender + content)
// that was not already on screen arrives, so two identical texts sent in a row
// are neither merged into one nor shown twice.
export function mergePage(prev, fetched) {
  const byId = new Map();
  const prevIds = new Set();
  for (const m of prev) {
    if (!isTemp(m)) { byId.set(m.id, m); prevIds.add(m.id); }
  }
  const fresh = [];
  for (const f of fetched || []) {
    if (!prevIds.has(f.id)) fresh.push(f);
    byId.set(f.id, f);
  }
  const used = new Set();
  const temps = prev.filter((t) => {
    if (!isTemp(t)) return false;
    const match = fresh.find((f) =>
      !used.has(f.id) && f.sender_email === t.sender_email && f.content === t.content);
    if (match) { used.add(match.id); return false; }
    return true;
  });
  return [...byId.values(), ...temps].sort(byTime);
}

// Cursor for the next older page, or null when nothing real is loaded.
export function olderCursor(messages) {
  const real = messages.filter((m) => !isTemp(m) && m.created_date);
  if (real.length === 0) return null;
  return real.reduce((min, m) => (byTime(m, min) < 0 ? m : min)).created_date;
}
