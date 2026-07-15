// Format a number of seconds as "m:ss" (or "mm:ss" when padMinutes is set).
export function formatDuration(totalSeconds, { padMinutes = false } = {}) {
  const secs = Math.max(0, Math.floor(totalSeconds || 0));
  const minutes = Math.floor(secs / 60);
  const seconds = secs % 60;
  const mm = padMinutes ? String(minutes).padStart(2, '0') : String(minutes);
  return `${mm}:${String(seconds).padStart(2, '0')}`;
}
