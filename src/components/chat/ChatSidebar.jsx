import { useState } from 'react';
import { Search, Menu, Plus } from 'lucide-react';
import ContactItem from './ContactItem';
import NewChatDialog from './NewChatDialog';

export default function ChatSidebar({ conversations, activeId, onSelect, currentUser }) {
  const [search, setSearch] = useState('');
  const [showNewChat, setShowNewChat] = useState(false);

  const filtered = conversations.filter(c => {
    const otherName = c.participant_names?.find((_, i) => 
      c.participant_emails?.[i] !== currentUser?.email
    ) || c.participant_names?.[0] || '';
    return otherName.toLowerCase().includes(search.toLowerCase());
  });

  return (
    <div className="h-full flex flex-col bg-card border-r border-border">
      {/* Header */}
      <div className="px-4 py-3 flex items-center justify-between border-b border-border">
        <div className="flex items-center gap-3">
          <button className="p-1.5 rounded-lg hover:bg-secondary transition-colors">
            <Menu className="w-5 h-5 text-muted-foreground" />
          </button>
          <h1 className="text-lg font-semibold text-foreground">Telegram</h1>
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
    </div>
  );
}