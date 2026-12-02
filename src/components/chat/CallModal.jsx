import { useState, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { client } from '@/api/client';
import { getIceServers } from '@/lib/iceServers';
import {
  getCallMedia, addLocalTracks, waitForIceGathering, attachRemoteStream, CONNECTION_FAILED_MESSAGE,
  collectRemoteTrack, canShareScreen, startScreenShare, stopScreenShare, keepLocalMediaAlive,
  candidateWriter, describeCandidates, RING_TIMEOUT_MS,
} from '@/lib/callMedia';
import { PhoneOff, Mic, MicOff, Video, VideoOff, MonitorUp, MonitorX } from 'lucide-react';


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
  const [callCode, setCallCode] = useState(null);
  const answerOpeningRef = useRef(false);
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
  const screenTrackRef = useRef(null);
  const stopKeepAliveRef = useRef(null);
  const ringTimerRef = useRef(null);
  const writerRef = useRef(null);
  const lastSignalRef = useRef(null);
  const [sharing, setSharing] = useState(false);
  const [, forceRender] = useState(0);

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
    const pc = new RTCPeerConnection(await getIceServers());
    pcRef.current = pc;
    addLocalTracks(pc, stream, type, { receiveMissing: true });

    pc.ontrack = (e) => {
      const remote = collectRemoteTrack(remoteStreamRef, e);
      const remoteEl = type === 'video' ? remoteVideoRef.current : remoteAudioRef.current;
      attachRemoteStream(remoteEl, remote);
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'connected') {
        clearTimeout(ringTimerRef.current);
        setStatus('active');
        setCallCode(client.e2ee.callCode(pc.localDescription?.sdp, pc.remoteDescription?.sdp));
      }
      if (pc.connectionState === 'failed') {
        const why = describeCandidates(writerRef.current?.types || [], lastSignalRef.current?.callee_ice);
        console.warn('[calls] connection failed;', why);
        fail(`${CONNECTION_FAILED_MESSAGE} (${why})`);
      }
    };
    stopKeepAliveRef.current = keepLocalMediaAlive(pc, localStreamRef, {
      isSharing: () => !!screenTrackRef.current,
      onChange: () => {
        if (localVideoRef.current) { localVideoRef.current.srcObject = null; localVideoRef.current.srcObject = localStreamRef.current; }
        forceRender((n) => n + 1);
      },
    });

    // Every candidate goes to caller_ice, including ones found while the call
    // row is still being created (those used to be dropped, and on long
    // distance calls they were often the TURN relay candidates).
    const writer = candidateWriter((json) =>
      client.entities.CallSignal.update(signalIdRef.current, { caller_ice: json }));
    writerRef.current = writer;
    pc.onicecandidate = (e) => {
      if (e.candidate) writer.add(e.candidate.toJSON());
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

    const callee = (contactEmail || '').trim().toLowerCase();
    if (!callee) throw new Error('This chat has no one else to call.');
    // The offer (with this side's DTLS fingerprint) is end-to-end encrypted
    // to the callee's devices, bound to this call's id.
    const newSignalId = crypto.randomUUID();
    let sealedOffer;
    try {
      sealedOffer = await client.e2ee.sealCallDescription({
        signalId: newSignalId, role: 'offer', peerEmail: callee, description: pc.localDescription,
      });
    } catch (err) {
      if (err?.emails) throw new Error(`${contactName || callee} has to open the updated app before you can call them.`);
      throw err;
    }
    const signal = await client.entities.CallSignal.create({
      id: newSignalId,
      caller_email: (currentUser.email || '').toLowerCase(),
      callee_email: callee,
      caller_name: currentUser.full_name || currentUser.email,
      callee_name: contactName,
      call_type: type,
      status: 'pending',
      offer_sdp: sealedOffer,
    });
    signalIdRef.current = signal.id;
    writer.enable();
    // Stop ringing if nobody answers, so no stale "pending" call is left behind.
    ringTimerRef.current = setTimeout(() => {
      if (pc.connectionState === 'connected' || endedRef.current) return;
      if (lastSignalRef.current?.answer_sdp) return;
      endedRef.current = true;
      cleanup();
      client.entities.CallSignal.update(signal.id, { status: 'ended' }).catch(() => {});
      setError('No answer.');
      setStatus('ended');
      setTimeout(onEnd, 2000);
    }, RING_TIMEOUT_MS);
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
      lastSignalRef.current = s;
      if (s.status === 'rejected' || s.status === 'ended') {
        clearInterval(pollRef.current);
        cleanup();
        setStatus('ended');
        setTimeout(onEnd, 1500);
        return;
      }
      if (s.answer_sdp && !pc.remoteDescription && !answerOpeningRef.current) {
        answerOpeningRef.current = true;
        let answer;
        try {
          answer = await client.e2ee.openCallDescription({
            signalId: signal.id, role: 'answer', peerEmail: callee, sealed: s.answer_sdp,
          });
        } catch (err) {
          console.warn('[calls] answer failed the end-to-end check', err?.code || err?.message);
          fail('The answer to this call could not be verified, so the call was stopped for your safety.');
          return;
        }
        await pc.setRemoteDescription(answer);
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
    clearTimeout(ringTimerRef.current);
    stopKeepAliveRef.current?.();
    screenTrackRef.current?.stop();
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

  const toggleShare = async () => {
    const pc = pcRef.current;
    if (!pc) return;
    if (screenTrackRef.current) {
      await stopScreenShare(pc, screenTrackRef.current, localStreamRef.current);
      screenTrackRef.current = null;
      setSharing(false);
      return;
    }
    try {
      screenTrackRef.current = await startScreenShare(pc, () => {
        stopScreenShare(pc, null, localStreamRef.current);
        screenTrackRef.current = null;
        setSharing(false);
      });
      setSharing(true);
    } catch (err) {
      if (err?.name !== 'NotAllowedError') setNotice(err?.message || 'Screen sharing could not start.');
    }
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

      {status === 'active' && callCode && (
        <p className="absolute top-6 right-4 z-20 text-white/80 text-xs px-3 py-1 rounded-full bg-black/60" title="Both phones show the same code when nobody is listening in. Read it aloud to check.">
          🔒 Call code {callCode}
        </p>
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
        {type === 'video' && status === 'active' && canShareScreen(pcRef.current) && (
          <button onClick={toggleShare} title={sharing ? 'Stop sharing' : 'Share screen'} className={`w-14 h-14 rounded-full flex items-center justify-center ${sharing ? 'bg-green-500' : 'bg-white/10'}`}>
            {sharing ? <MonitorX className="w-6 h-6 text-white" /> : <MonitorUp className="w-6 h-6 text-white" />}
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
