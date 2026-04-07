import { useState, useRef } from 'react';
import { Send, Smile, Paperclip, Mic } from 'lucide-react';

export default function MessageInput({ onSend, onFileSelect, onStartVoice, disabled }) {
  const [text, setText] = useState('');
  const inputRef = useRef(null);
  const fileInputRef = useRef(null);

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
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  return (
    <div className="px-2 py-2 bg-card border-t border-border flex-shrink-0">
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