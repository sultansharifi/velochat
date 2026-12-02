import { useState, useRef } from 'react';
import { format } from 'date-fns';
import { Check, CheckCheck, Clock, Mic, ChevronDown, Reply, Pin, PinOff, Copy, LockOpen, Timer } from 'lucide-react';
import { MediaImg, MediaVideo, MediaAudio } from '@/lib/media';
import { messagePreview, e2eeFailureText } from '@/lib/messageStatus';
import { isMediaExpired } from '@/lib/mediaExpiry';
import * as Menu from '@radix-ui/react-dropdown-menu';

const menuItemClass =
  'flex items-center cursor-default select-none rounded-sm px-2 py-1.5 text-sm outline-none focus:bg-accent focus:text-accent-foreground';

const SWIPE_REPLY_PX = 60;
const LONG_PRESS_MS = 450;

function StatusTicks({ status }) {
  if (status === 'pending') {
    return <Clock aria-label="Sending" className="w-3 h-3 text-muted-foreground" />;
  }
  if (status === 'read') {
    return <CheckCheck aria-label="Read" className="w-3.5 h-3.5 text-sky-500" />;
  }
  if (status === 'delivered') {
    return <CheckCheck aria-label="Delivered" className="w-3.5 h-3.5 text-muted-foreground" />;
  }
  return <Check aria-label="Sent" className="w-3.5 h-3.5 text-muted-foreground" />;
}

function ReplyQuote({ quoted, isOwnQuoted, onClick }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="block w-full text-left mx-0 mb-1 rounded-lg bg-black/5 dark:bg-white/10 border-l-4 border-primary px-2 py-1 overflow-hidden"
    >
      <span className="block text-xs font-semibold text-primary truncate">
        {quoted ? (isOwnQuoted ? 'You' : (quoted.sender_name || quoted.sender_email)) : ''}
      </span>
      <span className="block text-xs text-muted-foreground truncate">
        {quoted ? messagePreview(quoted) : 'Message not available'}
      </span>
    </button>
  );
}

export default function MessageBubble({
  message,
  isOwn,
  status,
  senderLabel,
  replyTo,
  replyToMissing,
  isOwnReplyTo,
  isPinned,
  highlighted,
  onReply,
  onTogglePin,
  onQuoteClick,
}) {
  const [fullscreen, setFullscreen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [swipeX, setSwipeX] = useState(0);
  const touch = useRef(null);
  const time = message.created_date ? format(new Date(message.created_date), 'HH:mm') : '';
  const isTemp = typeof message.id === 'string' && message.id.startsWith('temp-');
  // Encrypted attachments carry their key in `file`; old plain ones only a path.
  const encrypted = message.e2ee_state === 'ok';
  const media = encrypted ? { file: message.file, value: null } : { value: message.file_url };
  const expired = isMediaExpired(message);
  const hasMedia = !expired && (encrypted ? !!message.file : !!message.file_url);
  const failure = e2eeFailureText(message);

  const Meta = () => (
    <span className="inline-flex items-center gap-0.5 ml-2 float-right mt-1 -mb-0.5">
      {message.e2ee_state === 'plain' && (
        <span title="Not end-to-end encrypted (sent before encryption was added)">
          <LockOpen aria-label="Not end-to-end encrypted" className="w-3 h-3 text-muted-foreground" />
        </span>
      )}
      {isPinned && <Pin aria-label="Pinned" className="w-3 h-3 text-muted-foreground rotate-45" />}
      <span className="text-[10px] text-muted-foreground leading-none">{time}</span>
      {isOwn && <StatusTicks status={status} />}
    </span>
  );

  // Swipe right to reply; press and hold to open the menu (phones).
  const onTouchStart = (e) => {
    if (isTemp) return;
    const t = e.touches[0];
    touch.current = {
      x: t.clientX,
      y: t.clientY,
      horizontal: null,
      timer: setTimeout(() => {
        if (touch.current) touch.current.longPressed = true;
        setSwipeX(0);
        setMenuOpen(true);
      }, LONG_PRESS_MS),
    };
  };
  const onTouchMove = (e) => {
    const s = touch.current;
    if (!s) return;
    const t = e.touches[0];
    const dx = t.clientX - s.x;
    const dy = t.clientY - s.y;
    if (Math.abs(dx) > 8 || Math.abs(dy) > 8) clearTimeout(s.timer);
    if (s.horizontal === null && (Math.abs(dx) > 8 || Math.abs(dy) > 8)) {
      s.horizontal = Math.abs(dx) > Math.abs(dy);
    }
    if (s.horizontal && dx > 0) setSwipeX(Math.min(dx, 90));
  };
  const onTouchEnd = () => {
    const s = touch.current;
    touch.current = null;
    if (!s) return;
    clearTimeout(s.timer);
    if (swipeX >= SWIPE_REPLY_PX && !s.longPressed) onReply?.(message);
    setSwipeX(0);
  };

  const copyText = () => {
    if (message.content) navigator.clipboard?.writeText(message.content).catch(() => {});
  };

  return (
    <>
      {fullscreen && hasMedia && (
        <div
          className="fixed inset-0 z-50 bg-black/90 flex items-center justify-center"
          onClick={() => setFullscreen(false)}
        >
          <MediaImg {...media} alt="" className="max-w-full max-h-full object-contain" />
        </div>
      )}
      <div
        id={`msg-${message.id}`}
        className={`group relative flex ${isOwn ? 'justify-end' : 'justify-start'} mb-0.5 px-1 rounded-lg transition-colors duration-700 ${
          highlighted ? 'bg-primary/15' : ''
        }`}
        onTouchStart={onTouchStart}
        onTouchMove={onTouchMove}
        onTouchEnd={onTouchEnd}
        onTouchCancel={onTouchEnd}
        onContextMenu={(e) => {
          if (isTemp) return;
          e.preventDefault();
          setMenuOpen(true);
        }}
      >
        {swipeX > 0 && (
          <span
            className="absolute left-1 top-1/2 -translate-y-1/2 w-7 h-7 rounded-full bg-secondary flex items-center justify-center"
            style={{ opacity: Math.min(swipeX / SWIPE_REPLY_PX, 1) }}
          >
            <Reply className="w-4 h-4 text-muted-foreground" />
          </span>
        )}
        <div
          className={`relative max-w-[72%] rounded-2xl shadow-sm overflow-hidden ${
            isOwn
              ? 'bg-message-out rounded-tr-sm text-foreground'
              : 'bg-message-in border border-border rounded-tl-sm text-foreground'
          }`}
          style={{
            transform: swipeX ? `translateX(${swipeX}px)` : undefined,
            transition: swipeX ? 'none' : 'transform 150ms ease-out',
            WebkitTouchCallout: 'none',
          }}
        >
          {!isTemp && (
            <Menu.Root open={menuOpen} onOpenChange={setMenuOpen}>
              <Menu.Trigger asChild>
                <button
                  type="button"
                  aria-label="Message options"
                  className="absolute top-1 right-1 z-10 p-0.5 rounded-full bg-background/70 opacity-0 group-hover:opacity-100 focus:opacity-100 data-[state=open]:opacity-100 transition-opacity"
                >
                  <ChevronDown className="w-4 h-4 text-muted-foreground" />
                </button>
              </Menu.Trigger>
              <Menu.Portal>
              <Menu.Content
                align={isOwn ? 'end' : 'start'}
                sideOffset={4}
                className="z-50 min-w-[9rem] overflow-hidden rounded-md border bg-popover p-1 text-popover-foreground shadow-md"
              >
                <Menu.Item className={menuItemClass} onSelect={() => onReply?.(message)}>
                  <Reply className="w-4 h-4 mr-2" /> Reply
                </Menu.Item>
                <Menu.Item className={menuItemClass} onSelect={() => onTogglePin?.(message, !isPinned)}>
                  {isPinned
                    ? (<><PinOff className="w-4 h-4 mr-2" /> Unpin</>)
                    : (<><Pin className="w-4 h-4 mr-2" /> Pin</>)}
                </Menu.Item>
                {message.content && (
                  <Menu.Item className={menuItemClass} onSelect={copyText}>
                    <Copy className="w-4 h-4 mr-2" /> Copy
                  </Menu.Item>
                )}
              </Menu.Content>
              </Menu.Portal>
            </Menu.Root>
          )}

          {senderLabel && (
            <div className="px-3 pt-1.5 text-xs font-semibold text-primary truncate">{senderLabel}</div>
          )}

          {message.reply_to_id && (
            <div className="px-1.5 pt-1.5">
              <ReplyQuote
                quoted={replyTo}
                isOwnQuoted={isOwnReplyTo}
                onClick={() => !replyToMissing && onQuoteClick?.(message.reply_to_id)}
              />
            </div>
          )}

          {message.message_type === 'image' && hasMedia && (
            <MediaImg
              {...media}
              alt="Shared image"
              className="block max-w-full cursor-pointer hover:opacity-90 transition-opacity"
              style={{ maxHeight: '280px', objectFit: 'cover', width: '100%' }}
              onClick={() => setFullscreen(true)}
            />
          )}
          {message.message_type === 'video' && hasMedia && (
            <MediaVideo
              {...media}
              controls
              className="block max-w-full"
              style={{ maxHeight: '280px' }}
            />
          )}
          {message.message_type === 'audio' && hasMedia && (
            <div className="flex items-center gap-2 px-3 pt-2">
              <Mic className="w-4 h-4 text-primary flex-shrink-0" />
              <MediaAudio {...media} controls className="h-7" style={{ maxWidth: '180px' }} />
            </div>
          )}
          {expired && (
            <div className="flex items-center gap-2 px-3 pt-2 text-sm italic text-muted-foreground">
              <Timer className="w-4 h-4 flex-shrink-0" />
              {({ video: 'Video', audio: 'Voice message', image: 'Photo' })[message.message_type] || 'File'} expired after 24 hours
            </div>
          )}
          <div className="px-3 pt-1.5 pb-1.5">
            {failure && (
              <p className="text-sm italic text-muted-foreground">
                {failure}
                <Meta />
              </p>
            )}
            {!failure && message.content && (
              <p className="text-sm leading-relaxed whitespace-pre-wrap break-words" style={{ userSelect: 'text', WebkitUserSelect: 'text' }}>
                {message.content}
                <Meta />
              </p>
            )}
            {!failure && !message.content && <Meta />}
          </div>
        </div>
      </div>
    </>
  );
}
