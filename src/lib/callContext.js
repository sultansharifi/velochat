import { createContext, useContext } from 'react';

// The outgoing call lives at the app level, not inside a chat window, so
// leaving the chat (back button, another chat, another tab) does not hang up
// the call or turn the camera off.
export const CallContext = createContext(null);

export function useStartCall() {
  return useContext(CallContext);
}
