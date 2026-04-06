import { useState, useRef, useEffect } from 'react';
import { Search, Plus, Trash2, X, MessageCircle, Settings, Moon, Sun, Users, ChevronDown, ChevronRight } from 'lucide-react';
import { motion, useMotionValue, animate } from 'framer-motion';
import { base44 } from '@/api/base44Client';
import ContactItem from './ContactItem';
import NewChatDialog from './NewChatDialog';
import NewGroupDialog from './NewGroupDialog';

function PullToRefreshIndicator({ pullY }) {
  const opacity = useMotionValue(0);
  return (
    <motion.div
      className="absolute top-0 left-0 right-0 flex justify-center items-center py-2 z-10 pointer-events-none"
      style={{ opacity: pullY ? 1 : 0, y: -40 }}
    >
      <div className="w-7 h-7 rounded-full border-2 border-primary border-t-transparent animate-spin" />
    </motion.div>
  );
}

export default function ChatSidebar({ conversations, activeId, onSelect, currentUser, onRefresh }) {
  const [search, setSearch] = useState('');
  const [showNewChat, setShowNewChat] = useState(false);
  const [showNewGroup, setShowNewGroup] = useState(false);
  const [showNewMenu, setShowNewMenu] = useState(false);
  const [activeTab, setActiveTab] = useState('chats');
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [isDark, setIsDark] = useState(() => document.documentElement.classList.contains('dark'));
  const [groupsExpanded, setGroupsExpanded] = useState(true);
  const [dmsExpanded, setDmsExpanded] = useState(true);
  const pullY = useMotionValue(0);

  const toggleDark = () => {
    const next = !isDark;
    setIsDark(next);
    document.documentElement.classList.toggle('dark', next);
  };

  const handleDeleteAccount = async () => {
    try {
      if (currentUser?.id) await base44.entities.User.delete(currentUser.id);
    } catch (_) {}
    base44.auth.logout();
  };

  const handleDragEnd = async () => {
    if (pullY.get() > 55) {
      await onRefresh?.();
    }
    animate(pullY, 0, { type: 'spring', stiffness: 300, damping: 30 });
  };

  const dms = conversations.filter(c => !c.is_group);
  const groups = conversations.filter(c => c.is_group);

  const filterConvs = (list) => list.filter(c => {
    const name = c.is_group ? c.group_name : (
      c.participant_names?.find((_, i) => c.participant_emails?.[i] !== currentUser?.email) ||
      c.participant_names?.[0] || ''
    );
    return name.toLowerCase().includes(search.toLowerCase());
  });

  const SettingsContent = () => (
    <div className="flex-1 p-4 space-y-3 overflow-y-auto" style={{ paddingBottom: 'max(1rem, env(safe-area-inset-bottom))' }}>
      <div className="flex items-center gap-3 p-3 rounded-xl bg-secondary/50">
        {currentUser?.profile_photo ? (
          <img src={currentUser.profile_photo} alt="" className="w-12 h-12 rounded-full object-cover" />
        ) : (
          <div className="w-12 h-12 rounded-full bg-primary flex items-center justify-center text-primary-foreground font-bold text-lg">
            {(currentUser?.display_name || currentUser?.full_name || '?')[0].toUpperCase()}
          </div>
        )}
        <div>
          <p className="text-sm font-semibold text-foreground">{currentUser?.display_name || currentUser?.full_name}</p>
          <p className="text-xs text-muted-foreground">{currentUser?.email}</p>
        </div>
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
          <div className="flex gap-2">
            <button onClick={() => setConfirmDelete(false)} className="flex-1 py-2 rounded-lg bg-secondary text-sm font-medium">Cancel</button>
            <button onClick={handleDeleteAccount} className="flex-1 py-2 rounded-lg bg-destructive text-sm font-medium text-white">Delete</button>
          </div>
        </div>
      )}
    </div>
  );

  const ChatsList = () => (
    <motion.div
      className="h-full overflow-y-auto"
      style={{ y: pullY }}
      drag="y"
      dragConstraints={{ top: 0, bottom: 0 }}
      dragElastic={{ top: 0.3, bottom: 0 }}
      onDragEnd={handleDragEnd}
      dragDirectionLock
    >
      <div style={{ paddingBottom: 'max(1rem, env(safe-area-inset-bottom))' }}>
        {/* Direct Messages */}
        <button
          onClick={() => setDmsExpanded(v => !v)}
          className="w-full flex items-center gap-2 px-4 py-2 text-xs font-semibold text-muted-foreground uppercase tracking-wide hover:bg-secondary/40"
        >
          {dmsExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
          Direct Messages
        </button>
        {dmsExpanded && (
          filterConvs(dms).length === 0 ? (
            <div className="px-4 py-3 text-xs text-muted-foreground">No direct messages yet</div>
          ) : (
            filterConvs(dms).map(c => (
              <ContactItem key={c.id} conversation={c} isActive={activeId === c.id} onClick={() => onSelect(c.id)} currentUserEmail={currentUser?.email} />
            ))
          )
        )}

        {/* Groups */}
        <button
          onClick={() => setGroupsExpanded(v => !v)}
          className="w-full flex items-center gap-2 px-4 py-2 text-xs font-semibold text-muted-foreground uppercase tracking-wide hover:bg-secondary/40 mt-1"
        >
          {groupsExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
          Groups
        </button>
        {groupsExpanded && (
          filterConvs(groups).length === 0 ? (
            <div className="px-4 py-3 text-xs text-muted-foreground">No groups yet</div>
          ) : (
            filterConvs(groups).map(c => (
              <ContactItem key={c.id} conversation={c} isActive={activeId === c.id} onClick={() => onSelect(c.id)} currentUserEmail={currentUser?.email} />
            ))
          )
        )}
      </div>
    </motion.div>
  );

  return (
    <div className="h-full flex flex-col bg-card border-r border-border relative">
      {/* Header */}
      <div className="px-4 py-3 flex items-center justify-between border-b border-border flex-shrink-0" style={{ paddingTop: 'max(0.75rem, env(safe-area-inset-top))' }}>
        <h1 className="text-lg font-semibold text-foreground">Velochat</h1>
        <div className="relative">
          <button
            onClick={() => setShowNewMenu(v => !v)}
            className="p-2 rounded-full bg-primary text-primary-foreground hover:opacity-90 transition-opacity shadow-lg"
          >
            <Plus className="w-5 h-5" />
          </button>
          {showNewMenu && (
            <div className="absolute right-0 top-10 z-30 bg-card border border-border rounded-xl shadow-xl overflow-hidden w-44">
              <button
                onClick={() => { setShowNewChat(true); setShowNewMenu(false); }}
                className="w-full flex items-center gap-3 px-4 py-3 hover:bg-secondary/60 text-sm text-foreground"
              >
                <MessageCircle className="w-4 h-4 text-primary" /> New Chat
              </button>
              <button
                onClick={() => { setShowNewGroup(true); setShowNewMenu(false); }}
                className="w-full flex items-center gap-3 px-4 py-3 hover:bg-secondary/60 text-sm text-foreground"
              >
                <Users className="w-4 h-4 text-primary" /> New Group
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Search */}
      <div className="px-3 py-2 flex-shrink-0">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
          <input
            type="text"
            placeholder="Search"
            value={search}
            onChange={e => setSearch(e.target.value)}
            className="w-full pl-10 pr-4 py-2 rounded-full bg-secondary text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30"
          />
        </div>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-hidden flex flex-col">
        {/* Mobile: settings tab */}
        <div className={`flex-1 flex flex-col overflow-hidden ${activeTab === 'settings' ? 'flex md:hidden' : 'hidden'}`}>
          <div className="px-4 py-3 border-b border-border flex-shrink-0">
            <h2 className="text-base font-semibold text-foreground">Settings</h2>
          </div>
          <SettingsContent />
        </div>

        {/* Chats list */}
        <div className={`flex-1 relative overflow-hidden ${activeTab === 'chats' ? 'flex flex-col' : 'hidden md:flex md:flex-col'}`}>
          <ChatsList />
        </div>
      </div>

      {/* Mobile bottom nav */}
      <div className="flex md:hidden border-t border-border bg-card flex-shrink-0" style={{ paddingBottom: 'env(safe-area-inset-bottom)' }}>
        <button
          onClick={() => setActiveTab('chats')}
          className={`flex-1 flex flex-col items-center gap-1 py-2.5 text-xs font-medium transition-colors ${activeTab === 'chats' ? 'text-primary' : 'text-muted-foreground'}`}
        >
          <MessageCircle className="w-5 h-5" /> Chats
        </button>
        <button
          onClick={() => setActiveTab('settings')}
          className={`flex-1 flex flex-col items-center gap-1 py-2.5 text-xs font-medium transition-colors ${activeTab === 'settings' ? 'text-primary' : 'text-muted-foreground'}`}
        >
          <Settings className="w-5 h-5" /> Settings
        </button>
      </div>

      {/* Desktop settings panel */}
      {activeTab === 'settings' && (
        <div className="absolute inset-0 z-20 bg-card hidden md:flex flex-col">
          <div className="px-4 py-3 flex items-center gap-3 border-b border-border" style={{ paddingTop: 'max(0.75rem, env(safe-area-inset-top))' }}>
            <button onClick={() => setActiveTab('chats')} className="p-1.5 rounded-lg hover:bg-secondary">
              <X className="w-5 h-5 text-muted-foreground" />
            </button>
            <h2 className="text-lg font-semibold text-foreground">Settings</h2>
          </div>
          <SettingsContent />
        </div>
      )}

      <NewChatDialog open={showNewChat} onClose={() => setShowNewChat(false)} currentUser={currentUser} onCreated={onSelect} />
      <NewGroupDialog open={showNewGroup} onClose={() => setShowNewGroup(false)} currentUser={currentUser} onCreated={onSelect} />
    </div>
  );
}