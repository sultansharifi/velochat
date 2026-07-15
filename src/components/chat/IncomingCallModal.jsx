import { useState, useRef, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { toast } from 'sonner';
import { base44 } from '@/api/base44Client';
import { Phone, PhoneOff, Mic, MicOff, Video, VideoOff } from 'lucide-react';

const ICE_SERVERS = { iceServers: [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
]};

function getColor(name) {
  const colors = ['bg-red-400','bg-blue-400','bg-green-400','bg-purple-400','bg-orange-400','bg-pink-400','bg-teal-400','bg-cyan-400'];
  let h = 0;
  for (let i = 0; i < (name?.length || 0); i++) h = name.charCodeAt(i) + ((h << 5) - h);
  return colors[Math.abs(h) % colors.length];
}
function getInitials(name) {
  return name?.split(' ').map(n => n[0]).join('').toUpperCase().slice(0, 2) || '?';
}

export default function IncomingCallModal({ signal, onClose }) {
  const [phase, setPhase] = useState('ringing'); // ringing | connecting | active
  const [muted, setMuted] = useState(false);
  const [videoOff, setVideoOff] = useState(false);
  const [duration, setDuration] = useState(0);

  const pcRef = useRef(null);
  const localStreamRef = useRef(null);
  const appliedRef = useRef(new Set());
  const unsubRef = useRef(null);
  const remoteVideoRef = useRef(null);
  const localVideoRef = useRef(null);

  useEffect(() => {
    // Watch for caller hanging up during ringing
    const unsub = base44.entities.CallSignal.subscribe((event) => {
      if (event.id !== signal.id) return;
      if (event.data?.status === 'ended' || event.data?.status === 'rejected') {
        doCleanup(); onClose();
      }
    });
    unsubRef.current = unsub;
    return () => doCleanup();
  }, []);

  useEffect(() => {
    if (phase !== 'active') return;
    const t = setInterval(() => setDuration(d => d + 1), 1000);
    return () => clearInterval(t);
  }, [phase]);

  const doCleanup = () => {
    unsubRef.current?.();
    localStreamRef.current?.getTracks().forEach(t => t.stop());
    pcRef.current?.close();
  };

  const handleAccept = async () => {
    setPhase('connecting');
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: true, video: signal.call_type === 'video'
      });
      localStreamRef.current = stream;
      if (localVideoRef.current) localVideoRef.current.srcObject = stream;

      const pc = new RTCPeerConnection(ICE_SERVERS);
      pcRef.current = pc;
      stream.getTracks().forEach(t => pc.addTrack(t, stream));

      pc.ontrack = (e) => {
        if (remoteVideoRef.current) remoteVideoRef.current.srcObject = e.streams[0];
      };

      await pc.setRemoteDescription(new RTCSessionDescription(JSON.parse(signal.offer_sdp)));

      // Apply already-collected caller ICE candidates
      for (const c of JSON.parse(signal.caller_ice || '[]')) {
        const key = JSON.stringify(c);
        if (!appliedRef.current.has(key)) {
          appliedRef.current.add(key);
          try { await pc.addIceCandidate(new RTCIceCandidate(c)); } catch (e) { console.warn('Failed to add ICE candidate:', e); }
        }
      }

      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);

      const calleeCandidates = [];
      pc.onicecandidate = async (e) => {
        if (e.candidate) {
          calleeCandidates.push(e.candidate.toJSON());
          try {
            await base44.entities.CallSignal.update(signal.id, { callee_ice: JSON.stringify(calleeCandidates) });
          } catch (err) {
            console.warn('Failed to publish ICE candidate:', err);
          }
        }
      };

      await base44.entities.CallSignal.update(signal.id, {
        answer_sdp: JSON.stringify(pc.localDescription),
        status: 'active',
      });

      // Replace subscription: watch for caller end + new caller ICE candidates
      unsubRef.current?.();
      const newUnsub = base44.entities.CallSignal.subscribe(async (event) => {
        if (event.id !== signal.id) return;
        const d = event.data;
        if (d?.status === 'ended') { doCleanup(); onClose(); return; }
        if (d?.caller_ice && pc.remoteDescription) {
          for (const c of JSON.parse(d.caller_ice)) {
            const key = JSON.stringify(c);
            if (!appliedRef.current.has(key)) {
              appliedRef.current.add(key);
              try { await pc.addIceCandidate(new RTCIceCandidate(c)); } catch (e) { console.warn('Failed to add ICE candidate:', e); }
            }
          }
        }
      });
      unsubRef.current = newUnsub;
      setPhase('active');

    } catch (err) {
      console.error('Failed to accept call:', err);
      toast.error(
        err?.name === 'NotAllowedError'
          ? 'Camera/microphone access is required to answer the call.'
          : 'Could not connect the call. Please try again.'
      );
      setPhase('ringing');
    }
  };

  const handleReject = async () => {
    try {
      await base44.entities.CallSignal.update(signal.id, { status: 'rejected' });
    } catch (err) {
      console.error('Failed to reject call:', err);
    } finally {
      doCleanup(); onClose();
    }
  };

  const handleEnd = async () => {
    try {
      await base44.entities.CallSignal.update(signal.id, { status: 'ended' });
    } catch (err) {
      console.error('Failed to end call:', err);
    } finally {
      doCleanup(); onClose();
    }
  };

  const toggleMute = () => {
    const t = localStreamRef.current?.getAudioTracks()[0];
    if (t) { t.enabled = muted; setMuted(!muted); }
  };
  const toggleVideo = () => {
    const t = localStreamRef.current?.getVideoTracks()[0];
    if (t) { t.enabled = videoOff; setVideoOff(!videoOff); }
  };

  const fmt = (s) => `${Math.floor(s / 60).toString().padStart(2, '0')}:${(s % 60).toString().padStart(2, '0')}`;
  const callerName = signal.caller_name || signal.caller_email;

  if (phase === 'ringing') {
    return createPortal(
      <div className="fixed inset-0 z-50 bg-slate-900/95 flex flex-col items-center justify-center gap-10">
        <div className="flex flex-col items-center gap-4">
          <div className={`w-28 h-28 rounded-full flex items-center justify-center text-white text-3xl font-bold shadow-2xl ${getColor(callerName)}`}>
            {getInitials(callerName)}
          </div>
          <h2 className="text-white text-2xl font-semibold">{callerName}</h2>
          <p className="text-white/60 text-sm">
            Incoming {signal.call_type === 'video' ? '📹 Video' : '📞 Voice'} Call...
          </p>
        </div>
        <div className="flex items-center gap-16">
          <div className="flex flex-col items-center gap-2">
            <button onClick={handleReject} className="w-16 h-16 rounded-full bg-red-500 flex items-center justify-center text-white hover:bg-red-600 transition-colors shadow-xl">
              <PhoneOff className="w-7 h-7" />
            </button>
            <span className="text-white/60 text-sm">Decline</span>
          </div>
          <div className="flex flex-col items-center gap-2">
            <button onClick={handleAccept} className="w-16 h-16 rounded-full bg-green-500 flex items-center justify-center text-white hover:bg-green-600 transition-colors shadow-xl animate-pulse">
              <Phone className="w-7 h-7" />
            </button>
            <span className="text-white/60 text-sm">Accept</span>
          </div>
        </div>
      </div>,
      document.body
    );
  }

  // connecting or active
  return createPortal(
    <div className="fixed inset-0 z-50 bg-slate-900 flex flex-col">
      {signal.call_type === 'video' ? (
        <video ref={remoteVideoRef} autoPlay playsInline className="absolute inset-0 w-full h-full object-cover" />
      ) : (
        <video ref={remoteVideoRef} autoPlay playsInline className="hidden" />
      )}

      <div className="relative z-10 flex flex-col h-full items-center justify-between py-16 bg-black/40">
        <div className="flex flex-col items-center gap-4">
          <div className={`w-28 h-28 rounded-full flex items-center justify-center text-white text-3xl font-bold shadow-2xl ${getColor(callerName)}`}>
            {getInitials(callerName)}
          </div>
          <div className="text-center">
            <h2 className="text-white text-2xl font-semibold">{callerName}</h2>
            <p className="text-white/70 text-sm mt-1">{phase === 'connecting' ? 'Connecting...' : fmt(duration)}</p>
          </div>
        </div>

        {signal.call_type === 'video' && (
          <video ref={localVideoRef} autoPlay playsInline muted
            className={`absolute top-4 right-4 w-28 h-40 rounded-2xl object-cover border-2 border-white/20 shadow-xl z-20 ${videoOff ? 'hidden' : ''}`} />
        )}

        <div className="flex items-center gap-5">
          <button onClick={toggleMute} className={`w-14 h-14 rounded-full flex items-center justify-center transition-all ${muted ? 'bg-white text-slate-900' : 'bg-white/20 text-white'}`}>
            {muted ? <MicOff className="w-6 h-6" /> : <Mic className="w-6 h-6" />}
          </button>
          {signal.call_type === 'video' && (
            <button onClick={toggleVideo} className={`w-14 h-14 rounded-full flex items-center justify-center transition-all ${videoOff ? 'bg-white text-slate-900' : 'bg-white/20 text-white'}`}>
              {videoOff ? <VideoOff className="w-6 h-6" /> : <Video className="w-6 h-6" />}
            </button>
          )}
          <button onClick={handleEnd} className="w-16 h-16 rounded-full bg-red-500 flex items-center justify-center text-white hover:bg-red-600 shadow-xl">
            <PhoneOff className="w-7 h-7" />
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
}