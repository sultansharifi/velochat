import { useState, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { client } from '@/api/client';
import { ICE_SERVERS } from '@/lib/iceServers';
import { getCallMedia, addLocalTracks, waitForIceGathering, attachRemoteStream, CONNECTION_FAILED_MESSAGE } from '@/lib/callMedia';
import { PhoneOff, Mic, MicOff, Video, VideoOff } from 'lucide-react';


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
  const [status, setStatus] = useState('calling'); // calling | active | ended | error
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [hasLocalVideo, setHasLocalVideo] = useState(false);
  const [muted, setMuted] = useState(false);
  const [videoOff, setVideoOff] = useState(false);
  const [signalId, setSignalId] = useState(null);
  const pcRef = useRef(null);
  const localStreamRef = useRef(null);
  const localVideoRef = useRef(null);
  const remoteVideoRef = useRef(null);
  const remoteAudioRef = useRef(null);
  const remoteStreamRef = useRef(null);
  const pollRef = useRef(null);
  const signalIdRef = useRef(null);
  const appliedCandidatesRef = useRef(new Set());
  const endedRef = useRef(false);

  const stepRef = useRef('starting');
  const [step, setStepState] = useState('starting');
  const setStep = (v) => { stepRef.current = v; setStepState(v); };

  useEffect(() => {
    startCall().catch((err) => {
      console.warn('[calls] caller failed at step', stepRef.current, err?.name, err?.message);
      fail(`${err?.message || 'The call could not be started.'} (step: ${stepRef.current})`);
    });
    return () => cleanup();
  }, []);

  // Re-attach streams whenever the elements re-render.
  useEffect(() => {
    if (localVideoRef.current && localStreamRef.current) localVideoRef.current.srcObject = localStreamRef.current;
    const remoteEl = type === 'video' ? remoteVideoRef.current : remoteAudioRef.current;
    attachRemoteStream(remoteEl, remoteStreamRef.current);
  });

  const fail = (message) => {
    if (endedRef.current) return;
    cleanup();
    setError(message);
    setStatus('error');
    if (signalIdRef.current) {
      client.entities.CallSignal.update(signalIdRef.current, { status: 'ended' }).catch(() => {});
    }
  };

  const startCall = async () => {
    setStep('camera/microphone');
    const { stream, notice: mediaNotice } = await getCallMedia(type);
    localStreamRef.current = stream;
    setNotice(mediaNotice);
    setHasLocalVideo(stream.getVideoTracks().length > 0);
    if (localVideoRef.current) localVideoRef.current.srcObject = stream;

    setStep('connection setup');
    const pc = new RTCPeerConnection(ICE_SERVERS);
    pcRef.current = pc;
    addLocalTracks(pc, stream, type, { receiveMissing: true });

    pc.ontrack = (e) => {
      remoteStreamRef.current = e.streams[0];
      const remoteEl = type === 'video' ? remoteVideoRef.current : remoteAudioRef.current;
      attachRemoteStream(remoteEl, e.streams[0]);
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'connected') setStatus('active');
      if (pc.connectionState === 'failed') fail(CONNECTION_FAILED_MESSAGE);
    };

    // Candidates found after the offer is sent are trickled through caller_ice.
    const lateCandidates = [];
    let offerSent = false;
    pc.onicecandidate = (e) => {
      if (!e.candidate || !offerSent || !signalIdRef.current) return;
      lateCandidates.push(e.candidate.toJSON());
      client.entities.CallSignal.update(signalIdRef.current, { caller_ice: JSON.stringify(lateCandidates) }).catch(() => {});
    };

    setStep('creating offer');
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);

    // Wait (bounded) for ICE gathering so most candidates, including TURN
    // relay candidates, travel inside the offer.
    setStep('network discovery');
    // Short wait: the call should ring quickly. Candidates found later are
    // trickled through caller_ice.
    await waitForIceGathering(pc, 2000);
    console.info('[calls] ICE gathering state before sending offer:', pc.iceGatheringState);

    setStep('sending call');

    const signal = await client.entities.CallSignal.create({
      caller_email: currentUser.email,
      callee_email: contactEmail,
      caller_name: currentUser.full_name || currentUser.email,
      callee_name: contactName,
      call_type: type,
      status: 'pending',
      offer_sdp: JSON.stringify(pc.localDescription),
    });
    signalIdRef.current = signal.id;
    offerSent = true;
    setStep('waiting for answer');
    console.info('[calls] call signal created; ringing');
    setSignalId(signal.id);

    // Poll for answer
    pollRef.current = setInterval(async () => {
      let s;
      try {
        s = await client.entities.CallSignal.get(signal.id);
      } catch {
        return;
      }
      if (!s) return;
      if (s.status === 'rejected' || s.status === 'ended') {
        clearInterval(pollRef.current);
        cleanup();
        setStatus('ended');
        setTimeout(onEnd, 1500);
        return;
      }
      if (s.answer_sdp && !pc.remoteDescription) {
        await pc.setRemoteDescription(JSON.parse(s.answer_sdp));
      }
      if (s.callee_ice && pc.remoteDescription) {
        for (const candidate of JSON.parse(s.callee_ice)) {
          const key = JSON.stringify(candidate);
          if (!appliedCandidatesRef.current.has(key)) {
            appliedCandidatesRef.current.add(key);
            try {
              await pc.addIceCandidate(new RTCIceCandidate(candidate));
            } catch { /* ignore malformed candidate */ }
          }
        }
      }
    }, 1500);
  };

  const cleanup = () => {
    clearInterval(pollRef.current);
    pcRef.current?.close();
    localStreamRef.current?.getTracks().forEach(t => t.stop());
  };

  const endCall = async () => {
    endedRef.current = true;
    cleanup();
    if (signalId) {
      await client.entities.CallSignal.update(signalId, { status: 'ended' }).catch(() => {});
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
      {/* Remote media: video element for video calls, audio element for voice calls */}
      {type === 'video' ? (
        <video ref={remoteVideoRef} autoPlay playsInline className="absolute inset-0 w-full h-full object-cover" />
      ) : (
        <audio ref={remoteAudioRef} autoPlay />
      )}

      {/* Avatar overlay when no video */}
      {(type === 'voice' || status !== 'active') && (
        <div className="flex flex-col items-center gap-4 z-10">
          <div className={`w-24 h-24 rounded-full flex items-center justify-center text-white text-3xl font-bold ${getColor(contactName)}`}>
            {getInitials(contactName)}
          </div>
          <h2 className="text-white text-2xl font-semibold">{contactName}</h2>
          <p className="text-white/70 text-sm">
            {status === 'calling' ? 'Calling...' : status === 'active' ? 'Connected' : status === 'error' ? 'Call failed' : 'Call ended'}
          </p>
          {status === 'calling' && <p className="text-white/40 text-xs">{step === 'waiting for answer' ? 'Ringing' : step}</p>}
          {error && <p className="text-red-300 text-sm text-center max-w-xs px-4">{error}</p>}
          {!error && notice && <p className="text-amber-200 text-sm text-center max-w-xs px-4">{notice}</p>}
        </div>
      )}

      {/* Local video pip */}
      {type === 'video' && status === 'active' && notice && (
        <p className="absolute top-6 left-1/2 -translate-x-1/2 z-20 text-amber-200 text-xs text-center max-w-xs px-3 py-1 rounded-full bg-black/60">{notice}</p>
      )}
      {type === 'video' && hasLocalVideo && (
        <video ref={localVideoRef} autoPlay playsInline muted className="absolute bottom-24 right-4 w-28 h-40 object-cover rounded-xl border-2 border-white/30 z-20" />
      )}

      {/* Controls */}
      <div className="absolute bottom-10 flex items-center gap-6 z-20">
        {type === 'video' && hasLocalVideo && (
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
