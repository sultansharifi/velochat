import { useState } from 'react';
import { Search, Menu, Plus, Trash2, X } from 'lucide-react';
import { base44 } from '@/api/base44Client';
import ContactItem from './ContactItem';
import NewChatDialog from './NewChatDialog';

export default function ChatSidebar({ conversations, activeId, onSelect, currentUser }) {
  const [search, setSearch] = useState('');
  const [showNewChat, setShowNewChat] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const filtered = conversations.filter(c => {
    const otherName = c.participant_names?.find((_, i) =>
      c.participant_emails?.[i] !== currentUser?.email
    ) || c.participant_names?.[0] || '';
    return otherName.toLowerCase().includes(search.toLowerCase());
  });

  return (
    <div className="h-full flex flex-col bg-card border-r border-border relative">
      {/* Header */}
      <div className="px-4 py-3 flex items-center justify-between border-b border-border" style={{ paddingTop: 'max(0.75rem, env(safe-area-inset-top))' }}>
        <div className="flex items-center gap-3">
          <button
            onClick={() => setShowSettings(true)}
            className="p-1.5 rounded-lg hover:bg-secondary transition-colors"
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

      {/* Search */}
      <div className="px-3 py-2">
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

      {/* Chat List */}
      <div className="flex-1 overflow-y-auto">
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

      <NewChatDialog
        open={showNewChat}
        onClose={() => setShowNewChat(false)}
        currentUser={currentUser}
        onCreated={onSelect}
      />

      {/* Account Settings Panel */}
      {showSettings && (
        <div className="absolute inset-0 z-20 bg-card flex flex-col">
          <div className="px-4 py-3 flex items-center gap-3 border-b border-border" style={{ paddingTop: 'max(0.75rem, env(safe-area-inset-top))' }}>
            <button
              onClick={() => { setShowSettings(false); setConfirmDelete(false); }}
              className="p-1.5 rounded-lg hover:bg-secondary"
            >
              <X className="w-5 h-5 text-muted-foreground" />
            </button>
            <h2 className="text-lg font-semibold text-foreground">Account Settings</h2>
          </div>
          <div className="flex-1 p-4 space-y-3">
            <div className="p-3 rounded-xl bg-secondary/50">
              <p className="text-sm font-medium text-foreground">{currentUser?.display_name || currentUser?.full_name}</p>
              <p className="text-xs text-muted-foreground mt-0.5">{currentUser?.email}</p>
            </div>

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
                    onClick={() => base44.auth.logout()}
                    className="flex-1 py-2 rounded-lg bg-destructive text-sm font-medium text-white hover:opacity-90"
                  >
                    Delete
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}