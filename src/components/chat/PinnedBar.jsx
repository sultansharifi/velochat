import { Pin, X } from 'lucide-react';
import { messagePreview } from '@/lib/messageStatus';

// Bar under the chat header showing pinned messages, like WhatsApp.
// Tapping it jumps to the shown message and moves on to the next pin.
export default function PinnedBar({ pins, index, currentUserEmail, onJump, onUnpin }) {
  if (!pins.length) return null;
  const i = index % pins.length;
  const { id, message } = pins[i];
  const who = message
    ? (message.sender_email?.toLowerCase() === currentUserEmail?.toLowerCase()
        ? 'You'
        : (message.sender_name || message.sender_email))
    : '';

  return (
    <div className="flex items-stretch gap-2 px-3 py-1.5 bg-card border-b border-border flex-shrink-0">
      {pins.length > 1 && (
        <div className="flex flex-col gap-0.5 py-0.5" aria-hidden="true">
          {pins.map((p, n) => (
            <span key={p.id} className={`w-0.5 flex-1 rounded ${n === i ? 'bg-primary' : 'bg-muted-foreground/30'}`} />
          ))}
        </div>
      )}
      <button
        type="button"
        onClick={() => onJump(id, i)}
        className="flex-1 min-w-0 flex items-center gap-2 text-left"
        aria-label="Go to pinned message"
      >
        <Pin className="w-4 h-4 text-muted-foreground rotate-45 flex-shrink-0" />
        <span className="min-w-0">
          <span className="block text-xs font-semibold text-primary truncate">
            {pins.length > 1 ? `Pinned message ${i + 1} of ${pins.length}` : 'Pinned message'}
          </span>
          <span className="block text-xs text-muted-foreground truncate">
            {message ? `${who}: ${messagePreview(message)}` : 'Message not available'}
          </span>
        </span>
      </button>
      <button
        type="button"
        onClick={() => onUnpin(id)}
        aria-label="Unpin"
        className="p-1 rounded-full hover:bg-secondary self-center"
      >
        <X className="w-4 h-4 text-muted-foreground" />
      </button>
    </div>
  );
}
