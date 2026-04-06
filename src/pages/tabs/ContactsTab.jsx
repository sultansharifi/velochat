import { useState, useEffect } from 'react';
import { Search, UserPlus, Clock } from 'lucide-react';
import { base44 } from '@/api/base44Client';

const avatarColors = ['bg-red-400','bg-blue-400','bg-green-400','bg-purple-400','bg-orange-400','bg-pink-400','bg-teal-400','bg-cyan-400'];
function getColor(name) {
  let h = 0;
  for (let i = 0; i < (name?.length || 0); i++) h = name.charCodeAt(i) + ((h << 5) - h);
  return avatarColors[Math.abs(h) % avatarColors.length];
}
function getInitials(name) {
  return name?.split(' ').map(n => n[0]).join('').toUpperCase().slice(0, 2) || '?';
}

export default function ContactsTab({ currentUser, conversations, onOpenChat }) {
  const [search, setSearch] = useState('');

  // Extract unique contacts from conversations
  const contacts = [];
  const seen = new Set();
  conversations.forEach(c => {
    c.participant_emails?.forEach((email, i) => {
      if (email !== currentUser?.email && !seen.has(email)) {
        seen.add(email);
        contacts.push({ email, name: c.participant_names?.[i] || email });
      }
    });
  });

  const filtered = contacts.filter(c =>
    c.name.toLowerCase().includes(search.toLowerCase()) ||
    c.email.toLowerCase().includes(search.toLowerCase())
  );

  const findConversation = (email) => {
    return conversations.find(c =>
      !c.is_group && c.participant_emails?.includes(email)
    );
  };

  return (
    <div className="h-full flex flex-col bg-background" style={{ paddingTop: 'env(safe-area-inset-top)' }}>
      {/* Header */}
      <div className="px-4 py-3 bg-card border-b border-border flex-shrink-0">
        <h1 className="text-xl font-bold text-foreground mb-3">Contacts</h1>
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
          <input
            type="text"
            placeholder="Search"
            value={search}
            onChange={e => setSearch(e.target.value)}
            className="w-full pl-10 pr-4 py-2 rounded-full bg-secondary text-sm text-foreground placeholder:text-muted-foreground focus:outline-none"
          />
        </div>
      </div>

      {/* Invite */}
      <div className="border-b border-border">
        <button className="w-full flex items-center gap-3 px-4 py-3 hover:bg-secondary/50 transition-colors">
          <div className="w-10 h-10 rounded-full bg-primary/10 flex items-center justify-center">
            <UserPlus className="w-5 h-5 text-primary" />
          </div>
          <span className="text-sm font-medium text-primary">Invite Friends</span>
        </button>
      </div>

      {/* Contacts list */}
      <div className="flex-1 overflow-y-auto">
        {filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-center px-6">
            <div className="w-16 h-16 rounded-full bg-secondary flex items-center justify-center mb-3">
              <Search className="w-8 h-8 text-muted-foreground" />
            </div>
            <p className="text-muted-foreground text-sm">No contacts found</p>
            <p className="text-muted-foreground text-xs mt-1">Start a new chat to add contacts</p>
          </div>
        ) : (
          filtered.map(contact => {
            const conv = findConversation(contact.email);
            return (
              <button
                key={contact.email}
                onClick={() => conv && onOpenChat(conv.id)}
                className="w-full flex items-center gap-3 px-4 py-3 hover:bg-secondary/50 transition-colors"
              >
                <div className={`w-11 h-11 rounded-full flex items-center justify-center text-white font-semibold text-sm flex-shrink-0 ${getColor(contact.name)}`}>
                  {getInitials(contact.name)}
                </div>
                <div className="flex-1 text-left min-w-0">
                  <p className="text-sm font-semibold text-foreground truncate">{contact.name}</p>
                  <p className="text-xs text-muted-foreground flex items-center gap-1">
                    <Clock className="w-3 h-3" /> last seen recently
                  </p>
                </div>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}