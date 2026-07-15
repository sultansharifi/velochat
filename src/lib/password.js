// App-password hashing helpers.
//
// NOTE: This app gates access with a client-side "app password" check. A
// client-side check can always be bypassed by a determined user and is NOT a
// substitute for real server-side authentication (Base44 auth already handles
// identity). These helpers exist to avoid the worse problem of storing/reading
// the password in plaintext: we persist only a hash, so the raw password is
// never written to the database or returned to other clients. For strong
// protection move verification to a server-side function using a slow,
// salted hash (bcrypt/scrypt/argon2).

const HASH_PREFIX = 'sha256:';

export function isHashed(value) {
  return typeof value === 'string' && value.startsWith(HASH_PREFIX);
}

export async function hashPassword(password) {
  const data = new TextEncoder().encode(String(password));
  const digest = await crypto.subtle.digest('SHA-256', data);
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `${HASH_PREFIX}${hex}`;
}

// Compares a plaintext input against a stored value. Supports both hashed
// values and legacy plaintext values so existing accounts keep working until
// their password is next updated.
export async function verifyPassword(input, stored) {
  if (stored == null) return false;
  if (isHashed(stored)) {
    return (await hashPassword(input)) === stored;
  }
  return input === stored;
}
