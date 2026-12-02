// Photos, voice messages and videos in chats are kept for one day only.
//
//   * They are uploaded with a "t-" name (`<user-id>/t-<uuid>.bin`).
//   * The server stops serving a "t-" file to anyone but its owner 24 hours
//     after upload (storage policy in
//     supabase/migrations/20261202030000_media_expiry.sql).
//   * The sender's app deletes its own expired "t-" files from storage
//     whenever it is open (on start and every hour), which frees the space.
//   * Chats show "expired" instead of trying to load them.

export const MEDIA_TTL_MS = 24 * 60 * 60 * 1000;
export const TEMP_PREFIX = 't-';
// Remove 'image' here to keep photos.
export const EXPIRING_KINDS = new Set(['audio', 'video', 'image']);

export function isTemporaryPath(path) {
  return typeof path === 'string' && path.split('/').pop().startsWith(TEMP_PREFIX);
}

/** True when this message's attachment has passed its one-day life. */
export function isMediaExpired(message, now = Date.now()) {
  const path = message?.file?.path || message?.file_url;
  if (!isTemporaryPath(path) || !message?.created_date) return false;
  return now - new Date(message.created_date).getTime() >= MEDIA_TTL_MS;
}

/** Delete this user's own expired temporary uploads. Never throws. */
export async function cleanupMyExpiredUploads() {
  try {
    // Loaded lazily so the pure helpers above also run in Node tests.
    const { supabase } = await import('@/lib/supabase');
    const { data: userData } = await supabase.auth.getUser();
    const uid = userData?.user?.id;
    if (!uid) return 0;
    const bucket = supabase.storage.from('uploads');
    const cutoff = Date.now() - MEDIA_TTL_MS;
    let removed = 0;
    for (let offset = 0; offset < 10000; offset += 1000) {
      const { data, error } = await bucket.list(uid, { limit: 1000, offset, search: TEMP_PREFIX });
      if (error || !data?.length) break;
      const old = data
        .filter((o) => o.name.startsWith(TEMP_PREFIX) && o.created_at && new Date(o.created_at).getTime() < cutoff)
        .map((o) => `${uid}/${o.name}`);
      if (old.length) {
        const { error: rmError } = await bucket.remove(old);
        if (!rmError) removed += old.length;
      }
      if (data.length < 1000) break;
    }
    return removed;
  } catch {
    return 0;
  }
}

let timer = null;
/** Run the cleanup now and every hour while the app is open. */
export function startMediaCleanup() {
  cleanupMyExpiredUploads();
  if (!timer) timer = setInterval(cleanupMyExpiredUploads, 60 * 60 * 1000);
}
