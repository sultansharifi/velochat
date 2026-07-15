import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { toast } from 'sonner';
import { base44 } from '@/api/base44Client';
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel,
  AlertDialogContent, AlertDialogDescription, AlertDialogFooter,
  AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger
} from '@/components/ui/alert-dialog';
import {
  Bookmark, Phone, Monitor, FolderOpen, Bell, Shield,
  Database, Palette, Zap, Globe, ChevronRight, LogOut, User, Camera, Loader2
} from 'lucide-react';

export default function SettingsTab({ currentUser, onTabChange }) {
  const navigate = useNavigate();
  const [isDark, setIsDark] = useState(() => document.documentElement.classList.contains('dark'));
  const [powerSaving, setPowerSaving] = useState(false);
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

  const handleLogout = () => base44.auth.logout();

  const handleDeleteAccount = async () => {
    try {
      await base44.auth.updateMe({ deleted: true });
      base44.auth.logout();
    } catch (err) {
      console.error('Failed to delete account:', err);
      toast.error('Failed to delete account. Please try again.');
    }
  };

  const handlePhotoUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setPhotoLoading(true);
    try {
      const { file_url } = await base44.integrations.Core.UploadFile({ file });
      await base44.auth.updateMe({ profile_photo: file_url });
    } catch (err) {
      console.error('Failed to update profile photo:', err);
      toast.error('Failed to update profile photo. Please try again.');
    } finally {
      setPhotoLoading(false);
    }
  };

  const handleSaveProfile = async () => {
    setSaving(true);
    try {
      await base44.auth.updateMe({ display_name: displayName, bio });
      setEditingProfile(false);
    } catch (err) {
      console.error('Failed to save profile:', err);
      toast.error('Failed to save profile. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  const menuItems = [
    { icon: Bookmark, label: 'Saved Messages', color: 'text-blue-500', bg: 'bg-blue-500/10' },
    { icon: Phone, label: 'Recent Calls', color: 'text-green-500', bg: 'bg-green-500/10', action: () => navigate('/calls') },
    { icon: Monitor, label: 'Devices', color: 'text-purple-500', bg: 'bg-purple-500/10', badge: '1' },
    { icon: FolderOpen, label: 'Chat Folders', color: 'text-orange-500', bg: 'bg-orange-500/10' },
    { icon: Bell, label: 'Notifications and Sounds', color: 'text-red-500', bg: 'bg-red-500/10' },
    { icon: Shield, label: 'Privacy and Security', color: 'text-slate-500', bg: 'bg-slate-500/10' },
    { icon: Database, label: 'Data and Storage', color: 'text-cyan-500', bg: 'bg-cyan-500/10' },
    { icon: Globe, label: 'Language', color: 'text-teal-500', bg: 'bg-teal-500/10', value: 'English' },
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
              <img src={photo} alt="" className="w-full h-full object-cover" />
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
        <div className="flex items-center justify-between px-4 py-3 border-b border-border/50">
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
        <div className="flex items-center justify-between px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-yellow-500/10 flex items-center justify-center">
              <Zap className="w-4 h-4 text-yellow-500" />
            </div>
            <span className="text-sm text-foreground">Power Saving</span>
          </div>
          <button onClick={() => setPowerSaving(v => !v)} className={`w-11 h-6 rounded-full transition-colors relative ${powerSaving ? 'bg-primary' : 'bg-secondary'}`}>
            <div className={`absolute top-0.5 w-5 h-5 rounded-full bg-white shadow transition-transform ${powerSaving ? 'translate-x-5' : 'translate-x-0.5'}`} />
          </button>
        </div>
      </div>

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
              <span className="text-sm font-medium">Delete Account</span>
            </button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete Account</AlertDialogTitle>
              <AlertDialogDescription>
                Are you sure you want to delete your account? This action cannot be undone and all your data will be permanently removed.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction onClick={handleDeleteAccount} className="bg-red-500 hover:bg-red-600 text-white">
                Delete Account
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