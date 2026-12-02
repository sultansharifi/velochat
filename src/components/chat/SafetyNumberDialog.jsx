import { useEffect, useState } from 'react';
import { Lock, X, Loader2 } from 'lucide-react';
import { client } from '@/api/client';

// Compare these digits with the other person in person or on a call. If
// they match on both phones, nobody (including the server) swapped a key.
export default function SafetyNumberDialog({ conversation, contactEmail, contactName, onClose }) {
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!contactEmail) return;
    client.e2ee.safetyNumberWith(contactEmail)
      .then(setResult)
      .catch(() => setError('Could not load the security code. Check your connection.'));
  }, [contactEmail]);

  return (
    <div className="fixed inset-0 z-50 bg-black/50 flex items-end sm:items-center justify-center p-0 sm:p-4" onClick={onClose}>
      <div
        role="dialog"
        aria-label="Encryption"
        className="w-full sm:max-w-sm bg-card rounded-t-2xl sm:rounded-2xl shadow-2xl p-5"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between mb-3">
          <h2 className="font-semibold text-foreground flex items-center gap-2">
            <Lock className="w-4 h-4" /> End-to-end encryption
          </h2>
          <button type="button" onClick={onClose} aria-label="Close" className="p-1 rounded-full hover:bg-secondary">
            <X className="w-4 h-4" />
          </button>
        </div>

        {conversation?.is_group ? (
          <p className="text-sm text-muted-foreground">
            New messages in this group are encrypted on your device for every member&apos;s devices.
            The server stores only scrambled data. To check that nobody swapped a key, open a
            one-to-one chat with each member and compare your security codes.
          </p>
        ) : (
          <>
            <p className="text-sm text-muted-foreground mb-3">
              Compare this code with {contactName}, in person or on a call. If it is the same on
              both phones, your messages can only be read by the two of you.
            </p>
            {error && <p className="text-sm text-destructive">{error}</p>}
            {!error && !result && <Loader2 className="w-5 h-5 animate-spin text-primary mx-auto" />}
            {result && (
              <>
                {result.theirDevices === 0 ? (
                  <p className="text-sm text-foreground">{contactName} has not opened the updated app yet.</p>
                ) : (
                  <div className="grid grid-cols-4 gap-2 font-mono text-base text-center text-foreground bg-secondary rounded-lg p-3" dir="ltr">
                    {result.digits.map((g, i) => <span key={i}>{g}</span>)}
                  </div>
                )}
                <p className="text-xs text-muted-foreground mt-3">
                  Covers {result.myDevices} of your devices and {result.theirDevices} of theirs.
                  The code changes when either of you signs in on a new device.
                </p>
              </>
            )}
          </>
        )}

        <p className="text-xs text-muted-foreground mt-3">
          Not covered: who you talk to and when, group names and photos, profile pictures, stories, and messages sent before this update.
        </p>
      </div>
    </div>
  );
}
