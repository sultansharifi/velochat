import { useState } from 'react';
import { X, Send, Loader2 } from 'lucide-react';

export default function MediaPreview({ file, onSend, onCancel }) {
  const [caption, setCaption] = useState('');
  const [sending, setSending] = useState(false);

  const isVideo = file?.type?.startsWith('video/');
  const url = file ? URL.createObjectURL(file) : null;

  const handleSend = async () => {
    setSending(true);
    try {
      await onSend(file, caption.trim());
    } catch {
      // onSend surfaces its own error; keep the preview open so the user can retry
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="absolute inset-0 z-50 bg-black/80 flex flex-col items-center justify-center">
      {/* Close */}
      <button
        onClick={onCancel}
        className="absolute top-4 right-4 p-2 rounded-full bg-black/50 text-white hover:bg-black/70 transition-colors"
      >
        <X className="w-5 h-5" />
      </button>

      {/* Preview */}
      <div className="max-w-lg w-full mx-4 flex flex-col items-center gap-4">
        {isVideo ? (
          <video
            src={url}
            controls
            className="rounded-xl max-h-[60vh] w-full object-contain bg-black"
          />
        ) : (
          <img
            src={url}
            alt="Preview"
            className="rounded-xl max-h-[60vh] w-full object-contain"
          />
        )}

        {/* Caption + Send */}
        <div className="w-full flex items-center gap-2">
          <input
            type="text"
            value={caption}
            onChange={e => setCaption(e.target.value)}
            placeholder="Add a caption..."
            className="flex-1 px-4 py-2.5 rounded-full bg-white/10 text-white placeholder:text-white/50 text-sm focus:outline-none focus:ring-2 focus:ring-white/30"
            onKeyDown={e => e.key === 'Enter' && handleSend()}
          />
          <button
            onClick={handleSend}
            disabled={sending}
            className="p-3 rounded-full bg-primary text-primary-foreground hover:opacity-90 transition-opacity flex-shrink-0"
          >
            {sending ? <Loader2 className="w-5 h-5 animate-spin" /> : <Send className="w-5 h-5" />}
          </button>
        </div>
      </div>
    </div>
  );
}