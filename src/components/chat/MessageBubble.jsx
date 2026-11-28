import { useState } from 'react';
import { format } from 'date-fns';
import { CheckCheck, Mic } from 'lucide-react';
import { MediaImg, MediaVideo, MediaAudio } from '@/lib/media';

export default function MessageBubble({ message, isOwn }) {
  const [fullscreen, setFullscreen] = useState(false);
  const time = message.created_date ? format(new Date(message.created_date), 'HH:mm') : '';

  const Meta = () => (
    <span className="inline-flex items-center gap-0.5 ml-2 float-right mt-1 -mb-0.5">
      <span className="text-[10px] text-muted-foreground leading-none">{time}</span>
      {isOwn && <CheckCheck className="w-3.5 h-3.5 text-primary" />}
    </span>
  );

  return (
    <>
      {fullscreen && message.file_url && (
        <div
          className="fixed inset-0 z-50 bg-black/90 flex items-center justify-center"
          onClick={() => setFullscreen(false)}
        >
          <MediaImg value={message.file_url} alt="" className="max-w-full max-h-full object-contain" />
        </div>
      )}
      <div className={`flex ${isOwn ? 'justify-end' : 'justify-start'} mb-0.5 px-1`}>
        <div
          className={`relative max-w-[72%] rounded-2xl shadow-sm overflow-hidden ${
            isOwn
              ? 'bg-message-out rounded-tr-sm text-foreground'
              : 'bg-message-in border border-border rounded-tl-sm text-foreground'
          }`}
        >
          {message.message_type === 'image' && message.file_url && (
            <MediaImg
              value={message.file_url}
              alt="Shared image"
              className="block max-w-full cursor-pointer hover:opacity-90 transition-opacity"
              style={{ maxHeight: '280px', objectFit: 'cover', width: '100%' }}
              onClick={() => setFullscreen(true)}
            />
          )}
          {message.message_type === 'video' && message.file_url && (
            <MediaVideo
              value={message.file_url}
              controls
              className="block max-w-full"
              style={{ maxHeight: '280px' }}
            />
          )}
          {message.message_type === 'audio' && message.file_url && (
            <div className="flex items-center gap-2 px-3 pt-2">
              <Mic className="w-4 h-4 text-primary flex-shrink-0" />
              <MediaAudio value={message.file_url} controls className="h-7" style={{ maxWidth: '180px' }} />
            </div>
          )}
          <div className="px-3 pt-1.5 pb-1.5">
            {message.content && (
              <p className="text-sm leading-relaxed whitespace-pre-wrap break-words" style={{ userSelect: 'text', WebkitUserSelect: 'text' }}>
                {message.content}
                <Meta />
              </p>
            )}
            {!message.content && <Meta />}
          </div>
        </div>
      </div>
    </>
  );
}