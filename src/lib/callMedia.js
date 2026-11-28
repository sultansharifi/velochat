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
  if (type === 'video' && stream.getVideoTracks().length === 0) pc.addTransceiver('video', { direction: 'recvonly' });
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
