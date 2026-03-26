import { useState } from 'react';
import { format } from 'date-fns';
import { Check, CheckCheck, Play, Mic } from 'lucide-react';

export default function MessageBubble({ message, isOwn }) {
  const time = message.created_date ? format(new Date(message.created_date), 'HH:mm') : '';

  return (
    <div className={`flex ${isOwn ? 'justify-end' : 'justify-start'} mb-1`}>
      <div
        className={`relative max-w-[75%] px-3 py-1.5 rounded-xl shadow-sm ${
          isOwn
            ? 'bg-message-out rounded-tr-sm'
            : 'bg-message-in rounded-tl-sm'
        }`}
      >
        {message.message_type === 'image' && message.file_url && (
          <a href={message.file_url} target="_blank" rel="noopener noreferrer">
            <img
              src={message.file_url}
              alt="Shared image"
              className="rounded-lg max-w-full mb-1 cursor-pointer hover:opacity-90 transition-opacity"
              style={{ maxHeight: '300px', objectFit: 'cover' }}
            />
          </a>
        )}
        {message.message_type === 'video' && message.file_url && (
          <video
            src={message.file_url}
            controls
            className="rounded-lg max-w-full mb-1"
            style={{ maxHeight: '300px' }}
          />
        )}
        {message.message_type === 'audio' && message.file_url && (
          <div className="flex items-center gap-2 mb-1">
            <Mic className="w-4 h-4 text-primary flex-shrink-0" />
            <audio src={message.file_url} controls className="h-8" style={{ maxWidth: '200px' }} />
          </div>
        )}
        <p className="text-sm text-foreground leading-relaxed whitespace-pre-wrap break-words">
          {message.content}
        </p>
        <div className={`flex items-center gap-1 mt-0.5 ${isOwn ? 'justify-end' : 'justify-end'}`}>
          <span className="text-[10px] text-muted-foreground">{time}</span>
          {isOwn && (
            <CheckCheck className="w-3.5 h-3.5 text-primary" />
          )}
        </div>
      </div>
    </div>
  );
}