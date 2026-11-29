import { Capacitor, registerPlugin } from '@capacitor/core';

// Native plugin defined in android-extras/.../AppIconPlugin.java.
const AppIcon = registerPlugin('AppIcon');

// Keep in sync with AppIconPlugin.java and scripts/android-customize.mjs.
export const APP_ICONS = [
  { id: 'default', label: 'VeloChat' },
  { id: 'settings', label: 'Settings' },
  { id: 'calculator', label: 'Calculator' },
  { id: 'notes', label: 'Notes' },
  { id: 'weather', label: 'Weather' },
  { id: 'clock', label: 'Clock' },
];

export function canChangeAppIcon() {
  return Capacitor.getPlatform() === 'android' && Capacitor.isPluginAvailable('AppIcon');
}

export async function getAppIcon() {
  if (!canChangeAppIcon()) return 'default';
  const { icon } = await AppIcon.getIcon();
  return icon || 'default';
}

export async function setAppIcon(icon) {
  if (!canChangeAppIcon()) throw new Error('Changing the app icon needs the Android app');
  await AppIcon.setIcon({ icon });
}
