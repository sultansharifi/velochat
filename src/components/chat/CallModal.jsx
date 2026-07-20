import { useState, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { client } from '@/api/client';
import { PhoneOff, Mic, MicOff, Video, VideoOff } from 'lucide-react';

const ICE_SERVERS = {
  iceServers: [
    { urls: 'stun:stun.relay.metered.ca:80' },
    {
      urls: 'turn:global.relay.metered.ca:80',
      username: 'ad3c35d33b3cae6592421bf3',
      credential: 'fTQtcOjJmLDT20H2',
    },
    {
      urls: 'turn:global.relay.metered.ca:80?transport=tcp',
      username: 'ad3c35d33b3cae6592421bf3',
      credential: 'fTQtcOjJmLDT20H2',
    },
    {
      urls: 'turn:global.relay.metered.ca:443',
      username: 'ad3c35d33b3cae6592421bf3',
      credential: 'fTQtcOjJmLDT20H2',
    },
    {
      urls: 'turns:global.relay.metered.ca:443?transport=tcp',
      username: 'ad3c35d33b3cae6592421bf3',
      credential: 'fTQtcOjJmLDT20H2',
    },
  ],
};

const avatarColors = ['bg-red-400','bg-blue-400','bg-green-400','bg-purple-400','bg-orange-400','bg-pink-400','bg-teal-400','bg-cyan-400'];
function getColor(name) {
  let h = 0;
  for (let i = 0; i < (name?.length || 0); i++) h = name.charCodeAt(i) + ((h << 5) - h);
  return avatarColors[Math.abs(h) % avatarColors.length];
}
function getInitials(name) {
  return name?.split(' ').map(n => n[0]).join('').toUpperCase().slice(0, 2) || '?';
}

export default function CallModal({ type, contactName, contactEmail, currentUser, onEnd }) {
  const [status, setStatus] = useState('calling'); // calling | active | ended
  const [muted, setMuted] = useState(false);
  const [videoOff, setVideoOff] = useState(false);
  const [signalId, setSignalId] = useState(null);
  const pcRef = useRef(null);
  const localStreamRef = useRef(null);
  const localVideoRef = useRef(null);
  const remoteVideoRef = useRef(null);
  const pollRef = useRef(null);
  const appliedCandidatesRef = useRef(new Set());

  useEffect(() => {
    startCall();
    return () => cleanup();
  }, []);

  const startCall = async () => {
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: true,
      video: type === 'video',
    });
    localStreamRef.current = stream;
    if (localVideoRef.current) localVideoRef.current.srcObject = stream;

    const pc = new RTCPeerConnection(ICE_SERVERS);
    pcRef.current = pc;
    stream.getTracks().forEach(t => pc.addTrack(t, stream));

    pc.ontrack = (e) => {
      if (remoteVideoRef.current) remoteVideoRef.current.srcObject = e.streams[0];
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);

    // Wait for ICE gathering
    await new Promise(resolve => {
      if (pc.iceGatheringState === 'complete') return resolve();
      pc.onicegatheringstatechange = () => { if (pc.iceGatheringState === 'complete') resolve(); };
      setTimeout(resolve, 3000);
    });

    const signal = await client.entities.CallSignal.create({
      caller_email: currentUser.email,
      callee_email: contactEmail,
      caller_name: currentUser.full_name || currentUser.email,
      callee_name: contactName,
      call_type: type,
      status: 'pending',
      offer_sdp: JSON.stringify(pc.localDescription),
    });
    setSignalId(signal.id);

    // Poll for answer
    pollRef.current = setInterval(async () => {
      const updated = await client.entities.CallSignal.filter({ id: signal.id });
      const s = updated[0];
      if (!s) return;
      if (s.status === 'rejected' || s.status === 'ended') {
        clearInterval(pollRef.current);
        setStatus('ended');
        setTimeout(onEnd, 1500);
        return;
      }
      if (s.answer_sdp && !pc.remoteDescription) {
        await pc.setRemoteDescription(JSON.parse(s.answer_sdp));
        setStatus('active');
      }
      if (s.callee_ice && pc.remoteDescription) {
        for (const candidate of JSON.parse(s.callee_ice)) {
          const key = JSON.stringify(candidate);
          if (!appliedCandidatesRef.current.has(key)) {
            appliedCandidatesRef.current.add(key);
            try {
              await pc.addIceCandidate(new RTCIceCandidate(candidate));
            } catch {}
          }
        }
      }
    }, 2000);
  };

  const cleanup = () => {
    clearInterval(pollRef.current);
    pcRef.current?.close();
    localStreamRef.current?.getTracks().forEach(t => t.stop());
  };

  const endCall = async () => {
    cleanup();
    if (signalId) {
      await client.entities.CallSignal.update(signalId, { status: 'ended' });
    }
    setStatus('ended');
    onEnd();
  };

  const toggleMute = () => {
    localStreamRef.current?.getAudioTracks().forEach(t => { t.enabled = muted; });
    setMuted(v => !v);
  };

  const toggleVideo = () => {
    localStreamRef.current?.getVideoTracks().forEach(t => { t.enabled = videoOff; });
    setVideoOff(v => !v);
  };

  return createPortal(
    <div className="fixed inset-0 z-50 bg-black/90 flex flex-col items-center justify-center">
      {/* Remote video */}
      {type === 'video' && (
        <video ref={remoteVideoRef} autoPlay playsInline className="absolute inset-0 w-full h-full object-cover" />
      )}

      {/* Avatar overlay when no video */}
      {(type === 'voice' || status === 'calling') && (
        <div className="flex flex-col items-center gap-4 z-10">
          <div className={`w-24 h-24 rounded-full flex items-center justify-center text-white text-3xl font-bold ${getColor(contactName)}`}>
            {getInitials(contactName)}
          </div>
          <h2 className="text-white text-2xl font-semibold">{contactName}</h2>
          <p className="text-white/70 text-sm">
            {status === 'calling' ? 'Calling...' : status === 'active' ? 'Connected' : 'Call ended'}
          </p>
        </div>
      )}

      {/* Local video pip */}
      {type === 'video' && (
        <video ref={localVideoRef} autoPlay playsInline muted className="absolute bottom-24 right-4 w-28 h-40 object-cover rounded-xl border-2 border-white/30 z-20" />
      )}

      {/* Controls */}
      <div className="absolute bottom-10 flex items-center gap-6 z-20">
        {type === 'video' && (
          <button onClick={toggleVideo} className={`w-14 h-14 rounded-full flex items-center justify-center ${videoOff ? 'bg-white/20' : 'bg-white/10'}`}>
            {videoOff ? <VideoOff className="w-6 h-6 text-white" /> : <Video className="w-6 h-6 text-white" />}
          </button>
        )}
        <button onClick={toggleMute} className={`w-14 h-14 rounded-full flex items-center justify-center ${muted ? 'bg-white/20' : 'bg-white/10'}`}>
          {muted ? <MicOff className="w-6 h-6 text-white" /> : <Mic className="w-6 h-6 text-white" />}
        </button>
        <button onClick={endCall} className="w-16 h-16 rounded-full bg-red-500 flex items-center justify-center shadow-lg">
          <PhoneOff className="w-7 h-7 text-white" />
        </button>
      </div>
    </div>,
    document.body
  );
}
