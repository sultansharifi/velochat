// Runs after `npx cap add android` (see .github/workflows/android.yml).
// 1. Copies android-extras/ (icon-switch plugin, MainActivity, launcher icons)
//    into the generated android/ project.
// 2. Adds camera/microphone/notification permissions to AndroidManifest.xml.
// 3. Moves the launcher entry from MainActivity to one activity-alias per
//    app icon, so users can disguise the app (Settings, Calculator, ...).
import { cpSync, readFileSync, writeFileSync } from 'node:fs';

// Keep in sync with AppIconPlugin.java and src/lib/appIcon.js.
const ICONS = [
  { id: 'default', label: 'VeloChat' },
  { id: 'settings', label: 'Settings' },
  { id: 'calculator', label: 'Calculator' },
  { id: 'notes', label: 'Notes' },
  { id: 'weather', label: 'Weather' },
  { id: 'clock', label: 'Clock' },
];

cpSync('android-extras', 'android', { recursive: true });

const manifestPath = 'android/app/src/main/AndroidManifest.xml';
let manifest = readFileSync(manifestPath, 'utf8');

const permissions = [
  '<uses-permission android:name="android.permission.CAMERA" />',
  '<uses-permission android:name="android.permission.RECORD_AUDIO" />',
  '<uses-permission android:name="android.permission.MODIFY_AUDIO_SETTINGS" />',
  '<uses-permission android:name="android.permission.POST_NOTIFICATIONS" />',
  '<uses-feature android:name="android.hardware.camera" android:required="false" />',
  '<uses-feature android:name="android.hardware.microphone" android:required="false" />',
].map((line) => `    ${line}`).join('\n');
manifest = manifest.replace('<application', `${permissions}\n\n    <application`);

// Remove MainActivity's own launcher intent-filter; the aliases provide it.
const launcherFilter = /<intent-filter>\s*<action android:name="android\.intent\.action\.MAIN" \/>\s*<category android:name="android\.intent\.category\.LAUNCHER" \/>\s*<\/intent-filter>/;
if (!launcherFilter.test(manifest)) {
  throw new Error('Could not find the MAIN/LAUNCHER intent-filter in AndroidManifest.xml');
}
manifest = manifest.replace(launcherFilter, '');

const aliases = ICONS.map(({ id, label }) => {
  const name = `.Icon${id[0].toUpperCase()}${id.slice(1)}`;
  return `
        <activity-alias
            android:name="${name}"
            android:targetActivity=".MainActivity"
            android:enabled="${id === 'default'}"
            android:exported="true"
            android:label="${label}"
            android:icon="@drawable/ic_alias_${id}"
            android:roundIcon="@drawable/ic_alias_${id}">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity-alias>`;
}).join('\n');

// Aliases must come after the activity they target.
const activityEnd = manifest.indexOf('</activity>');
if (activityEnd === -1) throw new Error('Could not find </activity> in AndroidManifest.xml');
const insertAt = activityEnd + '</activity>'.length;
manifest = manifest.slice(0, insertAt) + '\n' + aliases + manifest.slice(insertAt);

writeFileSync(manifestPath, manifest);
console.log(`Customized ${manifestPath}: permissions + ${ICONS.length} icon aliases`);
