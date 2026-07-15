import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { useIsMobile } from './use-mobile';

const MOBILE_BREAKPOINT = 768;

let changeListeners;

function setupMatchMedia(initialWidth) {
  changeListeners = new Set();
  window.innerWidth = initialWidth;
  window.matchMedia = vi.fn().mockImplementation((query) => ({
    matches: window.innerWidth < MOBILE_BREAKPOINT,
    media: query,
    addEventListener: (_event, cb) => changeListeners.add(cb),
    removeEventListener: (_event, cb) => changeListeners.delete(cb),
  }));
}

function resizeTo(width) {
  window.innerWidth = width;
  act(() => {
    changeListeners.forEach((cb) => cb());
  });
}

describe('useIsMobile', () => {
  const originalWidth = window.innerWidth;

  afterEach(() => {
    window.innerWidth = originalWidth;
    vi.restoreAllMocks();
  });

  it('returns true when the viewport is narrower than the breakpoint', () => {
    setupMatchMedia(500);
    const { result } = renderHook(() => useIsMobile());
    expect(result.current).toBe(true);
  });

  it('returns false when the viewport is at or above the breakpoint', () => {
    setupMatchMedia(1024);
    const { result } = renderHook(() => useIsMobile());
    expect(result.current).toBe(false);
  });

  it('treats exactly the breakpoint width as not mobile', () => {
    setupMatchMedia(MOBILE_BREAKPOINT);
    const { result } = renderHook(() => useIsMobile());
    expect(result.current).toBe(false);
  });

  it('updates when the media query change event fires', () => {
    setupMatchMedia(1024);
    const { result } = renderHook(() => useIsMobile());
    expect(result.current).toBe(false);

    resizeTo(400);
    expect(result.current).toBe(true);

    resizeTo(900);
    expect(result.current).toBe(false);
  });

  it('removes its listener on unmount', () => {
    setupMatchMedia(500);
    const { unmount } = renderHook(() => useIsMobile());
    expect(changeListeners.size).toBe(1);
    unmount();
    expect(changeListeners.size).toBe(0);
  });
});
