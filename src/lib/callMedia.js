// Shared helpers for WebRTC calls.

// Ask for microphone (and camera for video calls) with a readable error.
export async function getCallMedia(type) {
  if (!navigator.mediaDevices?.getUserMedia) {
    throw new Error('This browser cannot make calls. Open the app in Chrome or Safari (not inside another app) over https.');
  }
  try {
    return await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true },
      video: type === 'video' ? { facingMode: 'user', width: { ideal: 640 }, height: { ideal: 480 } } : false,
    });
  } catch (err) {
    const name = err?.name || '';
    if (name === 'NotAllowedError' || name === 'SecurityError') {
      throw new Error(type === 'video'
        ? 'Camera or microphone permission was denied. Allow them in the browser settings for this site and try again.'
        : 'Microphone permission was denied. Allow it in the browser settings for this site and try again.');
    }
    if (name === 'NotFoundError' || name === 'OverconstrainedError') {
      throw new Error(type === 'video' ? 'No camera or microphone was found.' : 'No microphone was found.');
    }
    if (name === 'NotReadableError' || name === 'AbortError') {
      throw new Error('The camera or microphone is being used by another app. Close it and try again.');
    }
    throw new Error('Could not start the camera or microphone.');
  }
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
