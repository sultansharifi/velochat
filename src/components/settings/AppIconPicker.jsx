import { useEffect, useState } from 'react';
import {
  MessageCircle, Settings, Calculator, StickyNote, CloudSun, Clock, Check, Loader2, Smartphone,
} from 'lucide-react';
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel,
  AlertDialogContent, AlertDialogDescription, AlertDialogFooter,
  AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { APP_ICONS, canChangeAppIcon, getAppIcon, setAppIcon } from '@/lib/appIcon';

// Previews match the launcher icons in android-extras/.../res.
const PREVIEW = {
  default: { Icon: MessageCircle, bg: '#2F7CF6' },
  settings: { Icon: Settings, bg: '#6B7280' },
  calculator: { Icon: Calculator, bg: '#F59E0B' },
  notes: { Icon: StickyNote, bg: '#FACC15' },
  weather: { Icon: CloudSun, bg: '#38BDF8' },
  clock: { Icon: Clock, bg: '#111827' },
};

export default function AppIconPicker() {
  const supported = canChangeAppIcon();
  const [current, setCurrent] = useState('default');
  const [pending, setPending] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!supported) return;
    getAppIcon().then(setCurrent).catch(() => {});
  }, [supported]);

  const confirm = async () => {
    const icon = pending;
    setPending(null);
    setBusy(true);
    setError('');
    try {
      await setAppIcon(icon);
      setCurrent(icon);
    } catch (e) {
      setError(e?.message || 'Could not change the icon');
    } finally {
      setBusy(false);
    }
  };

  const pendingLabel = APP_ICONS.find((i) => i.id === pending)?.label;

  return (
    <div className="bg-card border-b border-border mt-2">
      <div className="px-4 py-2">
        <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide">App icon</p>
      </div>

      {!supported ? (
        <div className="flex items-center gap-3 px-4 pb-3 text-sm text-muted-foreground">
          <Smartphone className="w-4 h-4 shrink-0" />
          <span>Changing the app icon and name works in the Android app.</span>
        </div>
      ) : (
        <>
          <p className="px-4 pb-2 text-xs text-muted-foreground">
            Make VeloChat look like another app on your home screen.
          </p>
          <div className="grid grid-cols-3 gap-3 px-4 pb-4">
            {APP_ICONS.map(({ id, label }) => {
              const { Icon, bg } = PREVIEW[id];
              const selected = current === id;
              return (
                <button
                  key={id}
                  type="button"
                  disabled={busy || selected}
                  onClick={() => setPending(id)}
                  className={`flex flex-col items-center gap-1.5 rounded-xl p-2 transition-colors ${selected ? 'bg-primary/10 ring-2 ring-primary' : 'hover:bg-secondary'}`}
                >
                  <div className="relative w-12 h-12 rounded-2xl flex items-center justify-center" style={{ backgroundColor: bg }}>
                    <Icon className="w-6 h-6 text-white" />
                    {selected && (
                      <span className="absolute -top-1 -right-1 w-5 h-5 rounded-full bg-primary flex items-center justify-center">
                        <Check className="w-3 h-3 text-primary-foreground" />
                      </span>
                    )}
                  </div>
                  <span className="text-xs text-foreground">{label}</span>
                </button>
              );
            })}
          </div>
          {busy && (
            <div className="flex items-center gap-2 px-4 pb-3 text-xs text-muted-foreground">
              <Loader2 className="w-3 h-3 animate-spin" /> Changing icon…
            </div>
          )}
          {error && <p className="px-4 pb-3 text-xs text-red-500">{error}</p>}
        </>
      )}

      <AlertDialog open={!!pending} onOpenChange={(open) => !open && setPending(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Change app icon to “{pendingLabel}”?</AlertDialogTitle>
            <AlertDialogDescription>
              The home screen icon and name will change in a few seconds. The app may close; open it again
              from the new “{pendingLabel}” icon. You can switch back here any time.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={confirm}>Change</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
