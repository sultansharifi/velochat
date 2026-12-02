import * as e2ee from '@/lib/e2ee';
window.e2ee = e2ee;
window.mediaExpiry = await import('@/lib/mediaExpiry');
window.e2eeLoaded = true;
