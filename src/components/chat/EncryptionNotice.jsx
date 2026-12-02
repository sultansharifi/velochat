import { useEffect, useState } from 'react';
import { Lock, ShieldAlert } from 'lucide-react';
import { client } from '@/api/client';
import * as e2ee from '@/lib/e2ee';

// Shown at the top of every chat: says what is encrypted, warns when this
// device has no key yet, when the contact has no key yet, or when the
// contact's keys changed since this device last saw them.
export default function EncryptionNotice({ conversation, contactEmail, contactName, onVerify }) {
  const [deviceStatus, setDeviceStatus] = useState(e2ee.status());
  const [keyState, setKeyState] = useState(null);

  useEffect(() => {
    const off = e2ee.onStatus(setDeviceStatus);
    return () => { off(); };
  }, []);

  useEffect(() => {
    let cancelled = false;
    setKeyState(null);
    if (!contactEmail) return undefined;
    client.e2ee.contactKeyStatus(contactEmail)
      .then((s) => { if (!cancelled) setKeyState(s); })
      .catch(() => {});
    return () => { cancelled = true; };
  }, [contactEmail, conversation?.id, deviceStatus.state]);

  return (
    <div className="flex flex-col items-center gap-2 my-3">
      <button
        type="button"
        onClick={onVerify}
        className="max-w-sm text-center px-3 py-2 rounded-lg bg-amber-50 dark:bg-amber-900/20 text-xs text-amber-900 dark:text-amber-200"
      >
        <Lock className="inline w-3 h-3 mr-1 -mt-0.5" />
        New messages, photos, videos and voice messages in this chat are end-to-end encrypted.
        Older messages sent before this update are not, and are marked. Tap to verify.
      </button>

      {deviceStatus.state === 'error' && (
        <div role="alert" className="max-w-sm text-center px-3 py-2 rounded-lg bg-destructive/10 text-xs text-destructive">
          <ShieldAlert className="inline w-3 h-3 mr-1 -mt-0.5" />
          Encryption could not start on this device, so you cannot send messages yet. Check your connection and reopen the app.
        </div>
      )}

      {keyState?.state === 'no_keys' && (
        <div role="status" className="max-w-sm text-center px-3 py-2 rounded-lg bg-secondary text-xs text-muted-foreground">
          {contactName} has not opened the updated Velochat yet. You can send messages once they do.
        </div>
      )}

      {keyState?.state === 'changed' && (
        <div role="alert" className="max-w-sm text-center px-3 py-2 rounded-lg bg-destructive/10 text-xs text-foreground">
          <ShieldAlert className="inline w-3 h-3 mr-1 -mt-0.5 text-destructive" />
          {contactName}&apos;s security code changed. This happens when they sign in on a new phone or
          reinstall the app. If you did not expect it, compare codes before sending anything sensitive.
          <div className="mt-1.5 flex justify-center gap-3">
            <button type="button" onClick={onVerify} className="font-semibold text-primary">Verify</button>
            <button
              type="button"
              onClick={async () => { await keyState.accept(); setKeyState({ state: 'ok' }); }}
              className="font-semibold text-muted-foreground"
            >
              OK
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
