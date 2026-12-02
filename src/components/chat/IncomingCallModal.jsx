import { useState, useRef, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { client } from '@/api/client';
import { Phone, PhoneOff, Mic, MicOff, Video, VideoOff, MonitorUp, MonitorX } from 'lucide-react';
import { getIceServers } from '@/lib/iceServers';
import {
  getCallMedia, addLocalTracks, attachRemoteStream, CONNECTION_FAILED_MESSAGE,
  allowVideoSending, collectRemoteTrack, canShareScreen, startScreenShare, stopScreenShare,
  keepLocalMediaAlive, candidateWriter, describeCandidates,
} from '@/lib/callMedia';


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
  const [phase, setPhase] = useState('ringing'); // ringing | connecting | active | failed
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [hasLocalVideo, setHasLocalVideo] = useState(false);
  const [muted, setMuted] = useState(false);
  const [videoOff, setVideoOff] = useState(false);
  const [duration, setDuration] = useState(0);
  const [callCode, setCallCode] = useState(null);

  const pcRef = useRef(null);
  const localStreamRef = useRef(null);
  const appliedRef = useRef(new Set());
  const unsubRef = useRef(null);
  const pollRef = useRef(null);
  const remoteVideoRef = useRef(null);
  const localVideoRef = useRef(null);
  const remoteStreamRef = useRef(null);
  const screenTrackRef = useRef(null);
  const stopKeepAliveRef = useRef(null);
  const writerRef = useRef(null);
  const lastCallerIceRef = useRef(null);
  const [sharing, setSharing] = useState(false);
  const [, forceRender] = useState(0);

  useEffect(() => {
    // Watch for caller hanging up during ringing
    const unsub = client.entities.CallSignal.subscribe((event) => {
      if (event.id !== signal.id) return;
      if (event.data?.status === 'ended' || event.data?.status === 'rejected') {
        doCleanup(); onClose();
      }
    });
    unsubRef.current = unsub;
    // Do not depend on Realtime alone: also poll the call row.
    pollRef.current = setInterval(async () => {
      let d;
      try { d = await client.entities.CallSignal.get(signal.id); } catch { return; }
      if (!d) return;
      if (d.status === 'ended' || d.status === 'rejected') { doCleanup(); onClose(); return; }
      lastCallerIceRef.current = d.caller_ice;
      if (pcRef.current) await applyCallerIce(pcRef.current, d.caller_ice);
    }, 1500);
    return () => doCleanup();
  }, []);

  useEffect(() => {
    if (phase !== 'active') return;
    const t = setInterval(() => setDuration(d => d + 1), 1000);
    return () => clearInterval(t);
  }, [phase]);

  // Re-attach streams whenever the call screen re-renders.
  useEffect(() => {
    if (localVideoRef.current && localStreamRef.current) localVideoRef.current.srcObject = localStreamRef.current;
    attachRemoteStream(remoteVideoRef.current, remoteStreamRef.current);
  });

  const doCleanup = () => {
    clearInterval(pollRef.current);
    stopKeepAliveRef.current?.();
    screenTrackRef.current?.stop();
    unsubRef.current?.();
    localStreamRef.current?.getTracks().forEach(t => t.stop());
    pcRef.current?.close();
  };

  const applyCallerIce = async (pc, iceJson) => {
    if (!iceJson || !pc.remoteDescription) return;
    for (const c of JSON.parse(iceJson)) {
      const key = JSON.stringify(c);
      if (!appliedRef.current.has(key)) {
        appliedRef.current.add(key);
        try { await pc.addIceCandidate(new RTCIceCandidate(c)); } catch { /* ignore malformed candidate */ }
      }
    }
  };

  const handleAccept = async () => {
    setError('');
    setPhase('connecting');
    let step = 'checking call';
    try {
      // The offer is end-to-end encrypted by the caller's device and bound to
      // this call. A forged or swapped offer is refused before anything starts.
      let offer;
      try {
        offer = await client.e2ee.openCallDescription({
          signalId: signal.id, role: 'offer', peerEmail: signal.caller_email, sealed: signal.offer_sdp,
        });
      } catch (err) {
        console.warn('[calls] offer failed the end-to-end check', err?.code || err?.message);
        throw new Error('This call could not be verified as coming from this contact, so it was not answered.');
      }

      step = 'camera/microphone';
      const { stream, notice: mediaNotice } = await getCallMedia(signal.call_type);
      localStreamRef.current = stream;
      setNotice(mediaNotice);
      setHasLocalVideo(stream.getVideoTracks().length > 0);
      if (localVideoRef.current) localVideoRef.current.srcObject = stream;

      step = 'connection setup';
      const pc = new RTCPeerConnection(await getIceServers());
      pcRef.current = pc;

      pc.ontrack = (e) => {
        attachRemoteStream(remoteVideoRef.current, collectRemoteTrack(remoteStreamRef, e));
      };
      stopKeepAliveRef.current = keepLocalMediaAlive(pc, localStreamRef, {
        isSharing: () => !!screenTrackRef.current,
        onChange: () => {
          if (localVideoRef.current) { localVideoRef.current.srcObject = null; localVideoRef.current.srcObject = localStreamRef.current; }
          forceRender((n) => n + 1);
        },
      });
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === 'connected') {
          setPhase('active');
          setCallCode(client.e2ee.callCode(pc.localDescription?.sdp, pc.remoteDescription?.sdp));
        }
        if (pc.connectionState === 'failed') {
          const why = describeCandidates(writerRef.current?.types || [], lastCallerIceRef.current);
          console.warn('[calls] connection failed;', why);
          setError(`${CONNECTION_FAILED_MESSAGE} (${why})`);
          client.entities.CallSignal.update(signal.id, { status: 'ended' }).catch(() => {});
          doCleanup();
          setPhase('failed');
        }
      };

      // Register before creating the answer so no candidate is missed.
      // Writes are serialized so an older, shorter list never overwrites a newer one.
      const writer = candidateWriter((json) => client.entities.CallSignal.update(signal.id, { callee_ice: json }));
      writerRef.current = writer;
      writer.enable();
      pc.onicecandidate = (e) => {
        if (e.candidate) writer.add(e.candidate.toJSON());
      };

      // Read the latest row: the caller may have trickled more candidates since it rang.
      const fresh = await client.entities.CallSignal.get(signal.id).catch(() => signal);
      if (fresh.status === 'ended' || fresh.status === 'rejected') { doCleanup(); onClose(); return; }

      step = 'reading call';
      await pc.setRemoteDescription(new RTCSessionDescription(offer));
      // Attach to the transceivers the offer created; kinds we lack stay receive-only.
      addLocalTracks(pc, stream, signal.call_type);
      allowVideoSending(pc, signal.call_type);
      lastCallerIceRef.current = fresh.caller_ice;
      await applyCallerIce(pc, fresh.caller_ice);

      step = 'answering';
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);

      const sealedAnswer = await client.e2ee.sealCallDescription({
        signalId: signal.id, role: 'answer', peerEmail: signal.caller_email, description: pc.localDescription,
      });
      await client.entities.CallSignal.update(signal.id, {
        answer_sdp: sealedAnswer,
        status: 'active',
      });

      // Replace subscription: watch for caller end + new caller ICE candidates
      unsubRef.current?.();
      const newUnsub = client.entities.CallSignal.subscribe(async (event) => {
        if (event.id !== signal.id) return;
        const d = event.data;
        if (d?.status === 'ended') { doCleanup(); onClose(); return; }
        await applyCallerIce(pc, d?.caller_ice);
      });
      unsubRef.current = newUnsub;
    } catch (err) {
      console.warn('[calls] callee failed at step', step, err?.name, err?.message);
      doCleanup();
      setError(`${err?.message || 'The call could not be answered.'} (step: ${step})`);
      setPhase('failed');
    }
  };

  const handleReject = async () => {
    await client.entities.CallSignal.update(signal.id, { status: 'rejected' });
    doCleanup(); onClose();
  };

  const handleEnd = async () => {
    await client.entities.CallSignal.update(signal.id, { status: 'ended' });
    doCleanup(); onClose();
  };

  const toggleMute = () => {
    const t = localStreamRef.current?.getAudioTracks()[0];
    if (t) { t.enabled = muted; setMuted(!muted); }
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

  if (phase === 'failed') {
    return createPortal(
      <div className="fixed inset-0 z-50 bg-slate-900/95 flex flex-col items-center justify-center gap-6 px-6 text-center">
        <h2 className="text-white text-2xl font-semibold">{callerName}</h2>
        <p className="text-red-300 text-sm max-w-xs">{error}</p>
        <button onClick={() => { doCleanup(); onClose(); }} className="px-6 py-3 rounded-full bg-white/20 text-white">
          Close
        </button>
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
            {notice && <p className="text-amber-200 text-xs mt-2 max-w-xs mx-auto">{notice}</p>}
            {phase === 'active' && callCode && (
              <p className="text-white/80 text-xs mt-2" title="Both phones show the same code when nobody is listening in. Read it aloud to check.">
                🔒 Call code {callCode}
              </p>
            )}
          </div>
        </div>

        {signal.call_type === 'video' && hasLocalVideo && (
          <video ref={localVideoRef} autoPlay playsInline muted
            className={`absolute top-4 right-4 w-28 h-40 rounded-2xl object-cover border-2 border-white/20 shadow-xl z-20 ${videoOff ? 'hidden' : ''}`} />
        )}

        <div className="flex items-center gap-5">
          <button onClick={toggleMute} className={`w-14 h-14 rounded-full flex items-center justify-center transition-all ${muted ? 'bg-white text-slate-900' : 'bg-white/20 text-white'}`}>
            {muted ? <MicOff className="w-6 h-6" /> : <Mic className="w-6 h-6" />}
          </button>
          {signal.call_type === 'video' && hasLocalVideo && (
            <button onClick={toggleVideo} className={`w-14 h-14 rounded-full flex items-center justify-center transition-all ${videoOff ? 'bg-white text-slate-900' : 'bg-white/20 text-white'}`}>
              {videoOff ? <VideoOff className="w-6 h-6" /> : <Video className="w-6 h-6" />}
            </button>
          )}
          {signal.call_type === 'video' && phase === 'active' && canShareScreen(pcRef.current) && (
            <button onClick={toggleShare} title={sharing ? 'Stop sharing' : 'Share screen'} className={`w-14 h-14 rounded-full flex items-center justify-center transition-all ${sharing ? 'bg-green-500 text-white' : 'bg-white/20 text-white'}`}>
              {sharing ? <MonitorX className="w-6 h-6" /> : <MonitorUp className="w-6 h-6" />}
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