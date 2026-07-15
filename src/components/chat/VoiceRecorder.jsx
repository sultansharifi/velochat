import { useState, useRef, useEffect } from 'react';
import { toast } from 'sonner';
import { Mic, Square, Send, Trash2, Loader2 } from 'lucide-react';

export default function VoiceRecorder({ onSend, onCancel }) {
  const [recording, setRecording] = useState(false);
  const [audioBlob, setAudioBlob] = useState(null);
  const [audioUrl, setAudioUrl] = useState(null);
  const [duration, setDuration] = useState(0);
  const [sending, setSending] = useState(false);
  const mediaRecorderRef = useRef(null);
  const chunksRef = useRef([]);
  const timerRef = useRef(null);

  useEffect(() => {
    startRecording();
    return () => {
      clearInterval(timerRef.current);
      if (mediaRecorderRef.current?.state === 'recording') {
        mediaRecorderRef.current.stop();
      }
    };
  }, []);

  const startRecording = async () => {
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (err) {
      console.error('Microphone access failed:', err);
      toast.error('Could not access the microphone. Please check permissions.');
      onCancel();
      return;
    }
    const mr = new MediaRecorder(stream);
    mediaRecorderRef.current = mr;
    chunksRef.current = [];

    mr.ondataavailable = (e) => chunksRef.current.push(e.data);
    mr.onstop = () => {
      const blob = new Blob(chunksRef.current, { type: 'audio/webm' });
      setAudioBlob(blob);
      setAudioUrl(URL.createObjectURL(blob));
      stream.getTracks().forEach(t => t.stop());
    };

    mr.start();
    setRecording(true);
    timerRef.current = setInterval(() => setDuration(d => d + 1), 1000);
  };

  const stopRecording = () => {
    clearInterval(timerRef.current);
    mediaRecorderRef.current?.stop();
    setRecording(false);
  };

  const handleSend = async () => {
    if (!audioBlob) return;
    setSending(true);
    const file = new File([audioBlob], 'voice-message.webm', { type: 'audio/webm' });
    try {
      await onSend(file, duration);
    } catch {
      // onSend surfaces its own error; keep the recording so the user can retry
    } finally {
      setSending(false);
    }
  };

  const formatDuration = (s) => {
    const m = Math.floor(s / 60).toString().padStart(2, '0');
    const sec = (s % 60).toString().padStart(2, '0');
    return `${m}:${sec}`;
  };

  return (
    <div className="flex items-center gap-3 px-4 py-2.5 bg-primary/10 rounded-2xl border border-primary/20">
      {recording ? (
        <>
          <div className="flex items-center gap-2 flex-1">
            <div className="w-2.5 h-2.5 rounded-full bg-red-500 animate-pulse" />
            <span className="text-sm font-medium text-foreground">{formatDuration(duration)}</span>
            <div className="flex-1 flex items-center gap-0.5 h-5">
              {Array.from({ length: 20 }).map((_, i) => (
                <div
                  key={i}
                  className="w-1 bg-primary rounded-full animate-pulse"
                  style={{
                    height: `${Math.random() * 100}%`,
                    animationDelay: `${i * 0.05}s`,
                  }}
                />
              ))}
            </div>
          </div>
          <button
            onClick={stopRecording}
            className="p-2 rounded-full bg-red-500 text-white hover:bg-red-600 transition-colors"
          >
            <Square className="w-4 h-4" />
          </button>
        </>
      ) : audioUrl ? (
        <>
          <audio src={audioUrl} controls className="flex-1 h-8" style={{ maxWidth: '200px' }} />
          <span className="text-xs text-muted-foreground">{formatDuration(duration)}</span>
          <button onClick={onCancel} className="p-1.5 rounded-full hover:bg-secondary text-muted-foreground">
            <Trash2 className="w-4 h-4" />
          </button>
          <button
            onClick={handleSend}
            disabled={sending}
            className="p-2 rounded-full bg-primary text-primary-foreground hover:opacity-90 transition-opacity"
          >
            {sending ? <Loader2 className="w-4 h-4 animate-spin" /> : <Send className="w-4 h-4" />}
          </button>
        </>
      ) : null}
    </div>
  );
}