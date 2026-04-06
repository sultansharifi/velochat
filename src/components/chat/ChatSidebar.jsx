import { useState, useRef, useEffect } from 'react';
import { Search, Menu, Plus, Trash2, X, MessageCircle, Settings, Moon, Sun } from 'lucide-react';
import { motion, useMotionValue, useTransform, animate } from 'framer-motion';
import { base44 } from '@/api/base44Client';
import ContactItem from './ContactItem';
import NewChatDialog from './NewChatDialog';

function PullToRefreshIndicator({ pullY }) {
  const opacity = useTransform(pullY, [0, 60], [0, 1]);
  const scale = useTransform(pullY, [0, 60], [0.5, 1]);
  return (
    <motion.div
      className="absolute top-0 left-0 right-0 flex justify-center items-center py-2 z-10 pointer-events-none"
      style={{ opacity, scale, y: useTransform(pullY, v => v - 40) }}
    >
      <div className="w-7 h-7 rounded-full border-2 border-primary border-t-transparent animate-spin" />
    </motion.div>
  );
}

export default function ChatSidebar({ conversations, activeId, onSelect, currentUser, onRefresh }) {
  const [search, setSearch] = useState('');
  const [showNewChat, setShowNewChat] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [activeTab, setActiveTab] = useState('chats');
  const [isDark, setIsDark] = useState(() => document.documentElement.classList.contains('dark'));

  const toggleDark = () => {
    const next = !isDark;
    setIsDark(next);
    document.documentElement.classList.toggle('dark', next);
  };; // mobile tabs: 'chats' | 'settings'
  const [refreshing, setRefreshing] = useState(false);

  const pullY = useMotionValue(0);
  const listRef = useRef(null);

  const filtered = conversations.filter(c => {
    const otherName = c.participant_names?.find((_, i) =>
      c.participant_emails?.[i] !== currentUser?.email
    ) || c.participant_names?.[0] || '';
    return otherName.toLowerCase().includes(search.toLowerCase());
  });

  const handleDragEnd = async () => {
    if (pullY.get() > 55 && !refreshing) {
      setRefreshing(true);
      await onRefresh?.();
      setRefreshing(false);
    }
    animate(pullY, 0, { type: 'spring', stiffness: 300, damping: 30 });
  };

  const handleDeleteAccount = async () => {
    try {
      // Delete user data then logout
      if (currentUser?.id) {
        await base44.entities.User.delete(currentUser.id);
      }
    } catch (_) {
      // ignore, proceed to logout
    }
    base44.auth.logout();
  };

  const SettingsContent = () => (
    <div className="flex-1 p-4 space-y-3 overflow-y-auto" style={{ paddingBottom: 'max(1rem, env(safe-area-inset-bottom))' }}>
      <div className="p-3 rounded-xl bg-secondary/50">
        <p className="text-sm font-medium text-foreground">{currentUser?.display_name || currentUser?.full_name}</p>
        <p className="text-xs text-muted-foreground mt-0.5">{currentUser?.email}</p>
      </div>

      <button
        onClick={toggleDark}
        className="w-full flex items-center justify-between p-3 rounded-xl hover:bg-secondary/60 transition-colors"
      >
        <div className="flex items-center gap-3">
          {isDark ? <Sun className="w-4 h-4 text-yellow-400" /> : <Moon className="w-4 h-4 text-muted-foreground" />}
          <span className="text-sm font-medium text-foreground">{isDark ? 'Light Mode' : 'Dark Mode'}</span>
        </div>
        <div className={`w-10 h-5 rounded-full transition-colors ${isDark ? 'bg-primary' : 'bg-secondary'} relative`}>
          <div className={`absolute top-0.5 w-4 h-4 rounded-full bg-white shadow transition-transform ${isDark ? 'translate-x-5' : 'translate-x-0.5'}`} />
        </div>
      </button>

      {!confirmDelete ? (
        <button
          onClick={() => setConfirmDelete(true)}
          className="w-full flex items-center gap-3 p-3 rounded-xl text-destructive hover:bg-destructive/10 transition-colors text-sm font-medium"
        >
          <Trash2 className="w-4 h-4" />
          Delete Account
        </button>
      ) : (
        <div className="p-4 rounded-xl border border-destructive/30 bg-destructive/5 space-y-3">
          <p className="text-sm text-foreground font-medium">Are you sure? This cannot be undone.</p>
          <p className="text-xs text-muted-foreground">Your account and all data will be permanently deleted.</p>
          <div className="flex gap-2">
            <button
              onClick={() => setConfirmDelete(false)}
              className="flex-1 py-2 rounded-lg bg-secondary text-sm font-medium text-foreground hover:bg-secondary/80"
            >
              Cancel
            </button>
            <button
              onClick={handleDeleteAccount}
              className="flex-1 py-2 rounded-lg bg-destructive text-sm font-medium text-white hover:opacity-90"
            >
              Delete
            </button>
          </div>
        </div>
      )}
    </div>
  );

  return (
    <div className="h-full flex flex-col bg-card border-r border-border relative">

      {/* Header — desktop shows hamburger, mobile shows title only */}
      <div
        className="px-4 py-3 flex items-center justify-between border-b border-border flex-shrink-0"
        style={{ paddingTop: 'max(0.75rem, env(safe-area-inset-top))' }}
      >
        <div className="flex items-center gap-3">
          {/* Hamburger only on desktop */}
          <button
            onClick={() => setShowSettings(true)}
            className="hidden md:flex p-1.5 rounded-lg hover:bg-secondary transition-colors"
          >
            <Menu className="w-5 h-5 text-muted-foreground" />
          </button>
          <h1 className="text-lg font-semibold text-foreground">Velochat</h1>
        </div>
        <button
          onClick={() => setShowNewChat(true)}
          className="p-2 rounded-full bg-primary text-primary-foreground hover:opacity-90 transition-opacity shadow-lg"
        >
          <Plus className="w-5 h-5" />
        </button>
      </div>

      {/* Mobile: tab-based content */}
      <div className="flex-1 flex flex-col overflow-hidden">

        {/* On mobile, show settings tab content when activeTab === 'settings' */}
        <div className={`flex-1 flex flex-col overflow-hidden ${activeTab === 'settings' ? 'flex md:hidden' : 'hidden'}`}>
          <div className="px-4 py-3 border-b border-border flex-shrink-0">
            <h2 className="text-base font-semibold text-foreground">Account Settings</h2>
          </div>
          <SettingsContent />
        </div>

        {/* Chats list — always visible on desktop, visible on mobile when tab=chats */}
        <div className={`flex-1 flex flex-col overflow-hidden ${activeTab === 'chats' ? 'flex' : 'hidden md:flex'}`}>
          {/* Search */}
          <div className="px-3 py-2 flex-shrink-0">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
              <input
                type="text"
                placeholder="Search"
                value={search}
                onChange={e => setSearch(e.target.value)}
                className="w-full pl-10 pr-4 py-2 rounded-full bg-secondary text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30 transition-all"
              />
            </div>
          </div>

          {/* Pull-to-refresh + list */}
          <div className="flex-1 relative overflow-hidden">
            <PullToRefreshIndicator pullY={pullY} />
            <motion.div
              ref={listRef}
              className="h-full overflow-y-auto"
              style={{ y: pullY }}
              drag="y"
              dragConstraints={{ top: 0, bottom: 0 }}
              dragElastic={{ top: 0.3, bottom: 0 }}
              onDragEnd={handleDragEnd}
              dragDirectionLock
            >
              <div style={{ paddingBottom: 'max(1rem, env(safe-area-inset-bottom))' }}>
                {filtered.length === 0 ? (
                  <div className="flex flex-col items-center justify-center h-40 text-muted-foreground text-sm">
                    <p>No conversations yet</p>
                    <button
                      onClick={() => setShowNewChat(true)}
                      className="mt-2 text-primary hover:underline text-sm"
                    >
                      Start a new chat
                    </button>
                  </div>
                ) : (
                  filtered.map(c => (
                    <ContactItem
                      key={c.id}
                      conversation={c}
                      isActive={activeId === c.id}
                      onClick={() => onSelect(c.id)}
                      currentUserEmail={currentUser?.email}
                    />
                  ))
                )}
              </div>
            </motion.div>
          </div>
        </div>
      </div>

      {/* Bottom nav — mobile only */}
      <div
        className="flex md:hidden border-t border-border bg-card flex-shrink-0"
        style={{ paddingBottom: 'env(safe-area-inset-bottom)' }}
      >
        <button
          onClick={() => setActiveTab('chats')}
          className={`flex-1 flex flex-col items-center gap-1 py-2.5 text-xs font-medium transition-colors ${
            activeTab === 'chats' ? 'text-primary' : 'text-muted-foreground'
          }`}
        >
          <MessageCircle className="w-5 h-5" />
          Chats
        </button>
        <button
          onClick={() => setActiveTab('settings')}
          className={`flex-1 flex flex-col items-center gap-1 py-2.5 text-xs font-medium transition-colors ${
            activeTab === 'settings' ? 'text-primary' : 'text-muted-foreground'
          }`}
        >
          <Settings className="w-5 h-5" />
          Settings
        </button>
      </div>

      <NewChatDialog
        open={showNewChat}
        onClose={() => setShowNewChat(false)}
        currentUser={currentUser}
        onCreated={onSelect}
      />

      {/* Desktop Settings Panel (overlay) */}
      {showSettings && (
        <div className="absolute inset-0 z-20 bg-card flex-col hidden md:flex">
          <div
            className="px-4 py-3 flex items-center gap-3 border-b border-border"
            style={{ paddingTop: 'max(0.75rem, env(safe-area-inset-top))' }}
          >
            <button
              onClick={() => { setShowSettings(false); setConfirmDelete(false); }}
              className="p-1.5 rounded-lg hover:bg-secondary"
            >
              <X className="w-5 h-5 text-muted-foreground" />
            </button>
            <h2 className="text-lg font-semibold text-foreground">Account Settings</h2>
          </div>
          <SettingsContent />
        </div>
      )}
    </div>
  );
}