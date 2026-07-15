import { describe, it, expect } from 'vitest';
import { createPageUrl } from './index';

describe('createPageUrl', () => {
  it('prefixes the page name with a slash', () => {
    expect(createPageUrl('Home')).toBe('/Home');
  });

  it('replaces spaces with hyphens', () => {
    expect(createPageUrl('My Page')).toBe('/My-Page');
  });

  it('replaces every space, not just the first', () => {
    expect(createPageUrl('a b c d')).toBe('/a-b-c-d');
  });

  it('handles an empty string', () => {
    expect(createPageUrl('')).toBe('/');
  });

  it('leaves names without spaces unchanged apart from the prefix', () => {
    expect(createPageUrl('Chat-App')).toBe('/Chat-App');
  });
});
