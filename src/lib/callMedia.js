// Shared helpers for WebRTC calls.

// Errors that mean "this device has no usable camera/mic", as opposed to
// "the user refused permission".
const DEVICE_ERRORS = new Set(['NotFoundError', 'OverconstrainedError', 'NotReadableError', 'AbortError', 'DevicesNotFoundError', 'TrackStartError']);

const AUDIO = { echoCancellation: true, noiseSuppression: true };
const VIDEO = { facingMode: 'user', width: { ideal: 640 }, height: { ideal: 480 } };

function permissionError(type) {
  return new Error(type === 'video'
    ? 'Camera or microphone permission was denied. Allow them in the browser settings for this site and try again.'
    : 'Microphone permission was denied. Allow it in the browser settings for this site and try again.');
}

// Get local media for a call, degrading instead of failing when a device is
// missing or broken:
//   video call, no camera     -> audio only (you still see the other person)
//   no microphone             -> listen/watch only
// Returns { stream, notice } where notice explains what the other side will
// miss, or '' when everything is available. Throws only when permission is
// refused or the browser cannot do calls at all.
export async function getCallMedia(type) {
  if (!navigator.mediaDevices?.getUserMedia) {
    throw new Error('This browser cannot make calls. Open the app in Chrome or Safari (not inside another app) over https.');
  }
  const attempts = type === 'video'
    ? [
        { audio: AUDIO, video: VIDEO, notice: '' },
        { audio: AUDIO, video: false, notice: 'Your camera is not available, so the other person will not see you. You can still see and hear them.' },
        { audio: false, video: VIDEO, notice: 'Your microphone is not available, so the other person will not hear you.' },
      ]
    : [{ audio: AUDIO, video: false, notice: '' }];

  let lastName = '';
  for (const a of attempts) {
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: a.audio, video: a.video });
      console.info('[calls] local media:', stream.getAudioTracks().length, 'audio,', stream.getVideoTracks().length, 'video');
      return { stream, notice: a.notice };
    } catch (err) {
      lastName = err?.name || 'Error';
      console.warn('[calls] getUserMedia failed:', lastName, { audio: !!a.audio, video: !!a.video });
      if (lastName === 'NotAllowedError' || lastName === 'SecurityError') throw permissionError(type);
      if (!DEVICE_ERRORS.has(lastName)) break;
    }
  }
  if (DEVICE_ERRORS.has(lastName)) {
    // No usable camera or microphone: join anyway, receive only.
    console.warn('[calls] no usable camera or microphone; joining receive-only');
    return {
      stream: new MediaStream(),
      notice: type === 'video'
        ? 'No working camera or microphone was found. You can see and hear the other person, but they cannot see or hear you.'
        : 'No working microphone was found. You can hear the other person, but they cannot hear you.',
    };
  }
  throw new Error(`Could not start the camera or microphone (${lastName}).`);
}

// Add local tracks. On the caller side (receiveMissing = true), for any kind
// we lack we still offer to RECEIVE it, so the other side's audio/video
// reaches us. The callee needs no extra transceivers: the offer already
// created them, and kinds without a local track are answered receive-only.
export function addLocalTracks(pc, stream, type, { receiveMissing = false } = {}) {
  stream.getTracks().forEach(t => pc.addTrack(t, stream));
  if (!receiveMissing) return;
  if (stream.getAudioTracks().length === 0) pc.addTransceiver('audio', { direction: 'recvonly' });
  // sendrecv (with no track yet) so screen sharing can start later without
  // renegotiating the call.
  if (type === 'video' && stream.getVideoTracks().length === 0) pc.addTransceiver('video', { direction: 'sendrecv' });
}

// Callee side: let every video transceiver send, even without a camera, so
// screen sharing can start later without renegotiating the call.
export function allowVideoSending(pc, type) {
  if (type !== 'video') return;
  pc.getTransceivers().forEach((t) => {
    if (t.receiver.track?.kind === 'video' && t.direction === 'recvonly') t.direction = 'sendrecv';
  });
}

// Keep one MediaStream holding every remote track. A transceiver without a
// remote stream id (e.g. the other side had no camera when the call began)
// fires ontrack with no streams, which must not wipe out the audio.
export function collectRemoteTrack(ref, e) {
  const old = ref.current ? ref.current.getTracks().filter((t) => t.id !== e.track.id) : [];
  ref.current = new MediaStream([...old, e.track]);
  return ref.current;
}

function videoSender(pc) {
  return pc.getTransceivers().find((t) => t.receiver.track?.kind === 'video' && !t.stopped)?.sender || null;
}

export function canShareScreen(pc) {
  return !!navigator.mediaDevices?.getDisplayMedia && !!pc && !!videoSender(pc);
}

// Start sharing the screen in place of the camera. onStop runs when the
// person stops sharing from the browser's own "Stop sharing" bar.
export async function startScreenShare(pc, onStop) {
  const display = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
  const track = display.getVideoTracks()[0];
  const sender = videoSender(pc);
  if (!track || !sender) {
    display.getTracks().forEach((t) => t.stop());
    throw new Error('Screen sharing is only available in video calls.');
  }
  await sender.replaceTrack(track);
  track.addEventListener('ended', onStop);
  return track;
}

// Stop sharing and go back to the camera (or to nothing if there is none).
export async function stopScreenShare(pc, screenTrack, localStream) {
  screenTrack?.stop();
  const sender = videoSender(pc);
  const cam = localStream?.getVideoTracks().find((t) => t.readyState === 'live') || null;
  if (sender) await sender.replaceTrack(cam).catch(() => {});
}

// Phones (iOS Safari especially) stop the camera and sometimes the microphone
// while the page is in the background. When the page is visible again,
// replace any ended local track with a fresh one so the call carries on.
// Returns a function that stops watching.
/**
 * @param {RTCPeerConnection} pc
 * @param {{ current: MediaStream | null }} localStreamRef
 * @param {{ isSharing?: () => boolean, onChange?: () => void }} [options]
 */
export function keepLocalMediaAlive(pc, localStreamRef, { isSharing = undefined, onChange = undefined } = {}) {
  let busy = false;
  const recover = async () => {
    if (busy || document.visibilityState !== 'visible') return;
    const stream = localStreamRef.current;
    if (!stream || !pc || pc.connectionState === 'closed') return;
    const ended = stream.getTracks().filter((t) => t.readyState === 'ended');
    // Coming back also re-renders, which restarts paused remote playback.
    if (ended.length === 0) { onChange?.(); return; }
    busy = true;
    try {
      for (const old of ended) {
        let fresh;
        try {
          const s = await navigator.mediaDevices.getUserMedia(old.kind === 'video'
            ? { video: VIDEO } : { audio: AUDIO });
          fresh = s.getTracks()[0];
        } catch (err) {
          console.warn('[calls] could not restart', old.kind, err?.name);
          continue;
        }
        fresh.enabled = old.enabled;
        stream.removeTrack(old);
        stream.addTrack(fresh);
        // While the screen is shared, the video sender carries the screen;
        // the fresh camera goes back on when sharing stops.
        if (!(old.kind === 'video' && isSharing?.())) {
          const sender = pc.getSenders().find((x) => x.track === old)
            || pc.getTransceivers().find((t) => t.receiver.track?.kind === old.kind)?.sender;
          if (sender) await sender.replaceTrack(fresh).catch(() => {});
        }
        console.info('[calls] restarted local', old.kind, 'after the page came back');
      }
      onChange?.();
    } finally {
      busy = false;
    }
  };
  const onTrackEnded = () => setTimeout(recover, 300);
  localStreamRef.current?.getTracks().forEach((t) => t.addEventListener('ended', onTrackEnded));
  document.addEventListener('visibilitychange', recover);
  window.addEventListener('focus', recover);
  window.addEventListener('pageshow', recover);
  return () => {
    document.removeEventListener('visibilitychange', recover);
    window.removeEventListener('focus', recover);
    window.removeEventListener('pageshow', recover);
  };
}

// Wait until ICE gathering is complete or the timeout passes.
export function waitForIceGathering(pc, timeoutMs) {
  return new Promise((resolve) => {
    if (pc.iceGatheringState === 'complete') return resolve();
    const done = () => {
      if (pc.iceGatheringState === 'complete') {
        pc.removeEventListener('icegatheringstatechange', done);
        resolve();
      }
    };
    pc.addEventListener('icegatheringstatechange', done);
    setTimeout(() => {
      pc.removeEventListener('icegatheringstatechange', done);
      resolve();
    }, timeoutMs);
  });
}

// Attach a remote stream to a media element and start playback. Mobile
// browsers sometimes block autoplay; playback is retried on the next tap.
export function attachRemoteStream(el, stream) {
  if (!el || !stream) return;
  if (el.srcObject !== stream) el.srcObject = stream;
  const p = el.play?.();
  if (p && typeof p.catch === 'function') {
    p.catch(() => {
      const resume = () => { el.play?.().catch(() => {}); document.removeEventListener('click', resume); };
      document.addEventListener('click', resume);
    });
  }
}

export const CONNECTION_FAILED_MESSAGE =
  'The call could not connect. This usually means a relay (TURN) server is needed for this network.';

// Collects this side's ICE candidates and writes the full list to the call
// row. Writes are serialized so a slow, older write can never overwrite a
// newer, longer list (this lost relay candidates on long-distance calls).
// Candidates found before enable() are kept and written once it is called.
export function candidateWriter(write) {
  const list = [];
  let enabled = false;
  let queued = false;
  let chain = Promise.resolve();
  const flush = () => {
    if (!enabled || queued) return;
    queued = true;
    chain = chain.then(async () => {
      queued = false;
      await write(JSON.stringify(list)).catch(() => {});
    });
  };
  return {
    add(candidate) { list.push(candidate); flush(); },
    enable() { enabled = true; if (list.length) flush(); },
    get types() { return list.map((c) => / typ (\w+)/.exec(c.candidate || '')?.[1]).filter(Boolean); },
  };
}

// A short, credential-free summary of the connection for error messages, so
// a failed call says whether a relay was reachable.
export function describeCandidates(localTypes, remoteJson) {
  let remote = [];
  try { remote = (JSON.parse(remoteJson || '[]') || []).map((c) => / typ (\w+)/.exec(c.candidate || '')?.[1]); } catch { /* ignore */ }
  const has = (arr, t) => (arr.includes(t) ? 'yes' : 'no');
  return `relay here: ${has(localTypes, 'relay')}, relay other side: ${has(remote, 'relay')}`;
}

// How long an unanswered call rings before the caller gives up.
export const RING_TIMEOUT_MS = 45000;
