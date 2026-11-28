import { useEffect, useState } from 'react';
import { supabase } from '@/lib/supabase';

export const STORAGE_BUCKET = 'uploads';
const SIGNED_URL_TTL_SECONDS = 60 * 10;
const PUBLIC_PREFIX = `/storage/v1/object/public/${STORAGE_BUCKET}/`;
const OBJECT_PATH = /^[0-9a-f-]{36}\/[A-Za-z0-9._-]+$/i;

// Stored media values are object paths inside the private `uploads` bucket
// ("<user-id>/<random>.<ext>"). Older rows hold full public URLs from the
// previous public bucket; those are mapped back to their object path.
// Any other URL (e.g. an attacker-controlled host) is refused, so opening a
// chat never makes the browser contact a third-party server.
export function toObjectPath(value) {
  if (!value || typeof value !== 'string') return null;
  if (OBJECT_PATH.test(value)) return value;
  try {
    const url = new URL(value);
    const configured = new URL(import.meta.env.VITE_SUPABASE_URL || 'https://invalid.invalid');
    if (url.origin !== configured.origin) return null;
    const idx = url.pathname.indexOf(PUBLIC_PREFIX);
    if (idx !== 0) return null;
    const path = decodeURIComponent(url.pathname.slice(PUBLIC_PREFIX.length));
    return OBJECT_PATH.test(path) ? path : null;
  } catch {
    return null;
  }
}

export function useMediaUrl(value) {
  const [url, setUrl] = useState(null);
  useEffect(() => {
    let cancelled = false;
    setUrl(null);
    const path = toObjectPath(value);
    if (!path) return undefined;
    supabase.storage
      .from(STORAGE_BUCKET)
      .createSignedUrl(path, SIGNED_URL_TTL_SECONDS)
      .then(({ data }) => {
        if (!cancelled && data?.signedUrl) setUrl(data.signedUrl);
      });
    return () => { cancelled = true; };
  }, [value]);
  return url;
}

export function MediaImg({ value, ...props }) {
  const url = useMediaUrl(value);
  if (!url) return null;
  return <img src={url} {...props} />;
}

export function MediaVideo({ value, ...props }) {
  const url = useMediaUrl(value);
  if (!url) return null;
  return <video src={url} {...props} />;
}

export function MediaAudio({ value, ...props }) {
  const url = useMediaUrl(value);
  if (!url) return null;
  return <audio src={url} {...props} />;
}
