import { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { Phone, PhoneOff, Video, VideoOff, Mic, MicOff, Volume2 } from 'lucide-react';

const avatarColors = [
  'bg-red-400', 'bg-blue-400', 'bg-green-400', 'bg-purple-400',
  'bg-orange-400', 'bg-pink-400', 'bg-teal-400', 'bg-cyan-400'
];

function getAvatarColor(name) {
  let hash = 0;
  for (let i = 0; i < (name?.length || 0); i++) hash = name.charCodeAt(i) + ((hash << 5) - hash);
  return avatarColors[Math.abs(hash) % avatarColors.length];
}

function getInitials(name) {
  return name?.split(' ').map(n => n[0]).join('').toUpperCase().slice(0, 2) || '?';
}

export default function CallModal({ type, contactName, onEnd }) {
  const [status, setStatus] = useState('calling'); // calling | connected
  const [muted, setMuted] = useState(false);
  const [videoOff, setVideoOff] = useState(false);
  const [duration, setDuration] = useState(0);

  useEffect(() => {
    // Simulate pickup after 3s
    const pickup = setTimeout(() => setStatus('connected'), 3000);
    return () => clearTimeout(pickup);
  }, []);

  useEffect(() => {
    if (status !== 'connected') return;
    const timer = setInterval(() => setDuration(d => d + 1), 1000);
    return () => clearInterval(timer);
  }, [status]);

  const formatDuration = (s) => {
    const m = Math.floor(s / 60).toString().padStart(2, '0');
    const sec = (s % 60).toString().padStart(2, '0');
    return `${m}:${sec}`;
  };

  return createPortal(
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/90">
      <div className="relative w-full h-full flex flex-col items-center justify-between py-16">

        {/* Video background placeholder */}
        {type === 'video' && status === 'connected' && !videoOff && (
          <div className="absolute inset-0 bg-gradient-to-br from-slate-800 to-slate-900 flex items-center justify-center">
            <p className="text-white/20 text-sm">Camera preview</p>
          </div>
        )}

        {/* Top: contact info */}
        <div className="relative z-10 flex flex-col items-center gap-4">
          <div className={`w-28 h-28 rounded-full flex items-center justify-center text-white text-3xl font-bold shadow-2xl ${getAvatarColor(contactName)}`}>
            {getInitials(contactName)}
          </div>
          <div className="text-center">
            <h2 className="text-white text-2xl font-semibold">{contactName}</h2>
            <p className="text-white/70 text-sm mt-1">
              {status === 'calling'
                ? (type === 'video' ? '📹 Video calling...' : '📞 Calling...')
                : formatDuration(duration)}
            </p>
          </div>
        </div>

        {/* Self video pip */}
        {type === 'video' && status === 'connected' && !videoOff && (
          <div className="absolute top-4 right-4 w-28 h-40 rounded-2xl bg-slate-700 border-2 border-white/20 flex items-center justify-center shadow-xl overflow-hidden">
            <p className="text-white/30 text-xs">You</p>
          </div>
        )}

        {/* Bottom controls */}
        <div className="relative z-10 flex items-center gap-6">
          <button
            onClick={() => setMuted(!muted)}
            className={`w-14 h-14 rounded-full flex items-center justify-center transition-all ${
              muted ? 'bg-white text-slate-900' : 'bg-white/20 text-white'
            }`}
          >
            {muted ? <MicOff className="w-6 h-6" /> : <Mic className="w-6 h-6" />}
          </button>

          {type === 'video' && (
            <button
              onClick={() => setVideoOff(!videoOff)}
              className={`w-14 h-14 rounded-full flex items-center justify-center transition-all ${
                videoOff ? 'bg-white text-slate-900' : 'bg-white/20 text-white'
              }`}
            >
              {videoOff ? <VideoOff className="w-6 h-6" /> : <Video className="w-6 h-6" />}
            </button>
          )}

          <button
            onClick={onEnd}
            className="w-16 h-16 rounded-full bg-red-500 flex items-center justify-center text-white hover:bg-red-600 transition-colors shadow-xl"
          >
            <PhoneOff className="w-7 h-7" />
          </button>

          <button className="w-14 h-14 rounded-full bg-white/20 text-white flex items-center justify-center">
            <Volume2 className="w-6 h-6" />
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
}