import { useState, useRef, useEffect } from 'react';
import { Send, Smile, Paperclip, Mic, X } from 'lucide-react';
import { messagePreview } from '@/lib/messageStatus';

export default function MessageInput({ onSend, onFileSelect, onStartVoice, disabled, replyTo, replyToLabel, onCancelReply }) {
  const [text, setText] = useState('');
  const inputRef = useRef(null);
  const fileInputRef = useRef(null);

  useEffect(() => {
    if (replyTo) inputRef.current?.focus();
  }, [replyTo]);

  const handleFileChange = (e) => {
    const file = e.target.files?.[0];
    if (file) onFileSelect(file);
    e.target.value = '';
  };

  const handleSend = () => {
    if (!text.trim()) return;
    onSend(text.trim());
    setText('');
    inputRef.current?.focus();
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Escape' && replyTo) {
      onCancelReply?.();
      return;
    }
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  return (
    <div className="px-2 py-2 bg-card border-t border-border flex-shrink-0">
      {replyTo && (
        <div className="flex items-center gap-2 max-w-4xl mx-auto mb-2 rounded-lg bg-secondary border-l-4 border-primary px-3 py-1.5">
          <div className="flex-1 min-w-0">
            <span className="block text-xs font-semibold text-primary truncate">{replyToLabel}</span>
            <span className="block text-xs text-muted-foreground truncate">{messagePreview(replyTo)}</span>
          </div>
          <button onClick={onCancelReply} aria-label="Cancel reply" className="p-1 rounded-full hover:bg-background/60">
            <X className="w-4 h-4 text-muted-foreground" />
          </button>
        </div>
      )}
      <div className="flex items-end gap-1 max-w-4xl mx-auto">
        <button aria-label="Emoji" className="p-2 rounded-full hover:bg-secondary transition-colors flex-shrink-0 mb-0.5">
          <Smile className="w-5 h-5 text-muted-foreground" />
        </button>

        <div className="flex-1 relative">
          <textarea
            ref={inputRef}
            value={text}
            onChange={e => setText(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Message"
            rows={1}
            className="w-full resize-none bg-secondary rounded-3xl px-4 py-2.5 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 transition-all max-h-32 overflow-y-auto"
            style={{ minHeight: '42px' }}
          />
        </div>

        <input
          ref={fileInputRef}
          type="file"
          accept="image/*,video/*"
          className="hidden"
          onChange={handleFileChange}
        />
        <button
          onClick={() => fileInputRef.current?.click()}
          aria-label="Attach file"
          className="p-2 rounded-full hover:bg-secondary transition-colors flex-shrink-0 mb-0.5"
        >
          <Paperclip className="w-5 h-5 text-muted-foreground" />
        </button>

        {text.trim() ? (
          <button
            onClick={handleSend}
            disabled={disabled}
            aria-label="Send message"
            className="p-2.5 rounded-full bg-primary text-primary-foreground hover:opacity-90 active:scale-95 transition-all flex-shrink-0 mb-0.5 shadow-md"
          >
            <Send className="w-4 h-4" />
          </button>
        ) : (
          <button
            onClick={onStartVoice}
            aria-label="Voice message"
            className="p-2.5 rounded-full bg-primary text-primary-foreground hover:opacity-90 active:scale-95 transition-all flex-shrink-0 mb-0.5 shadow-md"
          >
            <Mic className="w-4 h-4" />
          </button>
        )}
      </div>
    </div>
  );
}