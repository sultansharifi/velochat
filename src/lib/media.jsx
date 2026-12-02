import { useEffect, useState } from 'react';
import { supabase } from '@/lib/supabase';
import { decryptedMediaUrl } from '@/lib/e2ee';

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

// End-to-end encrypted attachment: downloaded as ciphertext, decrypted on
// this device, shown from a local blob: URL.
export function useDecryptedUrl(file) {
  const [state, setState] = useState({ url: null, failed: false });
  const path = file?.path;
  useEffect(() => {
    let cancelled = false;
    setState({ url: null, failed: false });
    if (!path) return undefined;
    decryptedMediaUrl(file)
      .then((url) => { if (!cancelled) setState({ url, failed: false }); })
      .catch(() => { if (!cancelled) setState({ url: null, failed: true }); });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path]);
  return state;
}

function useAnyMediaUrl(value, file) {
  const plain = useMediaUrl(file ? null : value);
  const enc = useDecryptedUrl(file);
  return file ? enc : { url: plain, failed: false };
}

function Failed() {
  return <span className="block px-3 py-2 text-xs text-muted-foreground italic">Could not decrypt this file</span>;
}

export function MediaImg({ value, file = undefined, ...props }) {
  const { url, failed } = useAnyMediaUrl(value, file);
  if (failed) return <Failed />;
  if (!url) return null;
  return <img src={url} {...props} />;
}

export function MediaVideo({ value, file = undefined, ...props }) {
  const { url, failed } = useAnyMediaUrl(value, file);
  if (failed) return <Failed />;
  if (!url) return null;
  return <video src={url} {...props} />;
}

export function MediaAudio({ value, file = undefined, ...props }) {
  const { url, failed } = useAnyMediaUrl(value, file);
  if (failed) return <Failed />;
  if (!url) return null;
  return <audio src={url} {...props} />;
}
