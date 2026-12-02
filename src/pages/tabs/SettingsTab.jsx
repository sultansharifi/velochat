import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { client } from '@/api/client';
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel,
  AlertDialogContent, AlertDialogDescription, AlertDialogFooter,
  AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger
} from '@/components/ui/alert-dialog';
import {
  Phone, Shield,
  Palette, ChevronRight, LogOut, Camera, Loader2
} from 'lucide-react';
import { MediaImg } from '@/lib/media';
import AppIconPicker from '@/components/settings/AppIconPicker';

export default function SettingsTab({ currentUser }) {
  const navigate = useNavigate();
  const [isDark, setIsDark] = useState(() => document.documentElement.classList.contains('dark'));
  const [editingProfile, setEditingProfile] = useState(false);
  const [displayName, setDisplayName] = useState(currentUser?.display_name || currentUser?.full_name || '');
  const [bio, setBio] = useState(currentUser?.bio || '');
  const [photoLoading, setPhotoLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  const toggleDark = () => {
    const next = !isDark;
    setIsDark(next);
    document.documentElement.classList.toggle('dark', next);
  };

  // Signing out deletes this device's encryption key (see src/lib/e2ee).
  const handleLogout = () => {
    const okToLeave = window.confirm(
      'Log out?\n\nFor your safety this device\'s encryption key is deleted. After you sign in again, '
      + 'encrypted messages received before now cannot be read on this device.'
    );
    if (okToLeave) client.auth.logout();
  };

  const handleDeleteAccount = async () => {
    await client.auth.updateMe({ deleted: true });
    client.auth.logout();
  };

  const handlePhotoUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setPhotoLoading(true);
    const { file_url } = await client.integrations.Core.UploadFile({ file });
    await client.auth.updateMe({ profile_photo: file_url });
    setPhotoLoading(false);
  };

  const handleSaveProfile = async () => {
    setSaving(true);
    await client.auth.updateMe({ display_name: displayName, bio });
    setSaving(false);
    setEditingProfile(false);
  };

  // Only rows that work. Other settings (devices, folders, notifications,
  // privacy, language...) are being built in the new app (V2), not here.
  const menuItems = [
    { icon: Phone, label: 'Recent Calls', color: 'text-green-500', bg: 'bg-green-500/10', action: () => navigate('/calls') },
  ];

  const photo = currentUser?.profile_photo;
  const name = currentUser?.display_name || currentUser?.full_name || 'User';

  return (
    <div className="h-full flex flex-col bg-background overflow-y-auto" style={{ paddingTop: 'env(safe-area-inset-top)' }}>
      {/* Header */}
      <div className="px-4 py-3 bg-card border-b border-border flex items-center justify-between flex-shrink-0">
        <h1 className="text-xl font-bold text-foreground">Settings</h1>
        <button onClick={() => setEditingProfile(v => !v)} className="text-sm text-primary font-medium">
          {editingProfile ? 'Cancel' : 'Edit'}
        </button>
      </div>

      {/* Profile card */}
      <div className="bg-card border-b border-border px-4 py-4 flex items-center gap-4">
        <label className="relative cursor-pointer flex-shrink-0">
          <div className="w-16 h-16 rounded-full overflow-hidden bg-secondary">
            {photoLoading ? (
              <div className="w-full h-full flex items-center justify-center"><Loader2 className="w-5 h-5 animate-spin text-primary" /></div>
            ) : photo ? (
              <MediaImg value={photo} alt="" className="w-full h-full object-cover" />
            ) : (
              <div className="w-full h-full flex items-center justify-center text-2xl font-bold text-white bg-primary">
                {name[0]?.toUpperCase()}
              </div>
            )}
          </div>
          {editingProfile && (
            <>
              <div className="absolute inset-0 rounded-full bg-black/40 flex items-center justify-center">
                <Camera className="w-5 h-5 text-white" />
              </div>
              <input type="file" accept="image/*" className="hidden" onChange={handlePhotoUpload} />
            </>
          )}
        </label>

        <div className="flex-1 min-w-0">
          {editingProfile ? (
            <div className="space-y-2">
              <input
                value={displayName}
                onChange={e => setDisplayName(e.target.value)}
                placeholder="Display name"
                className="w-full bg-secondary rounded-lg px-3 py-1.5 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30"
              />
              <input
                value={bio}
                onChange={e => setBio(e.target.value)}
                placeholder="Bio (optional)"
                className="w-full bg-secondary rounded-lg px-3 py-1.5 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-primary/30"
              />
              <button
                onClick={handleSaveProfile}
                disabled={saving}
                className="px-4 py-1.5 rounded-lg bg-primary text-primary-foreground text-sm font-medium flex items-center gap-1"
              >
                {saving && <Loader2 className="w-3 h-3 animate-spin" />} Save
              </button>
            </div>
          ) : (
            <>
              <p className="text-base font-bold text-foreground truncate">{name}</p>
              {currentUser?.bio && <p className="text-xs text-muted-foreground truncate mt-0.5">{currentUser.bio}</p>}
              <p className="text-xs text-muted-foreground mt-0.5">{currentUser?.email}</p>
            </>
          )}
        </div>
      </div>

      {/* Menu items */}
      <div className="bg-card border-b border-border mt-2">
        {menuItems.map(({ icon: Icon, label, color, bg, badge, value, action }) => (
          <button
            key={label}
            onClick={action}
            className="w-full flex items-center gap-3 px-4 py-3 hover:bg-secondary/40 transition-colors border-b border-border/50 last:border-0"
          >
            <div className={`w-8 h-8 rounded-lg flex items-center justify-center flex-shrink-0 ${bg}`}>
              <Icon className={`w-4 h-4 ${color}`} />
            </div>
            <span className="flex-1 text-sm text-left text-foreground">{label}</span>
            {badge && <span className="bg-secondary text-muted-foreground text-xs px-2 py-0.5 rounded-full">{badge}</span>}
            {value && <span className="text-xs text-muted-foreground">{value}</span>}
            <ChevronRight className="w-4 h-4 text-muted-foreground" />
          </button>
        ))}
      </div>

      {/* Toggles */}
      <div className="bg-card border-b border-border mt-2">
        <div className="flex items-center justify-between px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-slate-500/10 flex items-center justify-center">
              <Palette className="w-4 h-4 text-slate-500" />
            </div>
            <span className="text-sm text-foreground">Dark Mode</span>
          </div>
          <button onClick={toggleDark} className={`w-11 h-6 rounded-full transition-colors relative ${isDark ? 'bg-primary' : 'bg-secondary'}`}>
            <div className={`absolute top-0.5 w-5 h-5 rounded-full bg-white shadow transition-transform ${isDark ? 'translate-x-5' : 'translate-x-0.5'}`} />
          </button>
        </div>
      </div>

      <AppIconPicker />

      {/* Privacy */}
      <div className="bg-card border-b border-border mt-2">
        <div className="px-4 py-2">
          <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide">Privacy</p>
        </div>
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <button className="w-full flex items-center gap-3 px-4 py-3 text-red-500 hover:bg-red-50 dark:hover:bg-red-950/20 transition-colors">
              <div className="w-8 h-8 rounded-lg bg-red-500/10 flex items-center justify-center">
                <Shield className="w-4 h-4 text-red-500" />
              </div>
              <span className="text-sm font-medium">Deactivate Account</span>
            </button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Deactivate Account</AlertDialogTitle>
              <AlertDialogDescription>
                Your profile will be hidden from other people and you will be signed out.
                This does not erase your data: messages you sent stay visible to the people
                you sent them to, and your account and files stay on the server.
                To have everything erased, contact the Velochat administrator.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction onClick={handleDeleteAccount} className="bg-red-500 hover:bg-red-600 text-white">
                Deactivate
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>

      {/* Logout */}
      <div className="bg-card mt-2 mb-4">
        <button
          onClick={handleLogout}
          aria-label="Log out"
          className="w-full flex items-center gap-3 px-4 py-3 text-red-500 hover:bg-red-50 dark:hover:bg-red-950/20 transition-colors"
        >
          <div className="w-8 h-8 rounded-lg bg-red-500/10 flex items-center justify-center">
            <LogOut className="w-4 h-4 text-red-500" />
          </div>
          <span className="text-sm font-medium">Log Out</span>
        </button>
      </div>
    </div>
  );
}