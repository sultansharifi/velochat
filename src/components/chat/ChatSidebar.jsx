import { useState } from 'react';
import { Search, Plus, MessageCircle, Users, ChevronDown, ChevronRight } from 'lucide-react';
import { motion, useMotionValue, animate } from 'framer-motion';
import ContactItem from './ContactItem';
import NewChatDialog from './NewChatDialog';
import NewGroupDialog from './NewGroupDialog';

export default function ChatSidebar({ conversations, activeId, onSelect, currentUser, onRefresh }) {
  const [search, setSearch] = useState('');
  const [showNewChat, setShowNewChat] = useState(false);
  const [showNewGroup, setShowNewGroup] = useState(false);
  const [showNewMenu, setShowNewMenu] = useState(false);
  const [dmsExpanded, setDmsExpanded] = useState(true);
  const [groupsExpanded, setGroupsExpanded] = useState(true);
  const pullY = useMotionValue(0);

  const handleDragEnd = async () => {
    if (pullY.get() > 55) await onRefresh?.();
    animate(pullY, 0, { type: 'spring', stiffness: 300, damping: 30 });
  };

  const dms = conversations.filter(c => !c.is_group);
  const groups = conversations.filter(c => c.is_group);

  const filterConvs = (list) => list.filter(c => {
    const name = c.is_group
      ? c.group_name
      : c.participant_names?.find((_, i) => c.participant_emails?.[i] !== currentUser?.email) || c.participant_names?.[0] || '';
    return name.toLowerCase().includes(search.toLowerCase());
  });

  return (
    <div className="h-full flex flex-col bg-card border-r border-border relative">
      {/* Header */}
      <div className="px-4 py-3 flex items-center justify-between border-b border-border flex-shrink-0"
        style={{ paddingTop: 'max(0.75rem, env(safe-area-inset-top))' }}>
        <h1 className="text-lg font-semibold text-foreground">Velochat</h1>
        <div className="relative">
          <button
            onClick={() => setShowNewMenu(v => !v)}
            aria-label="New conversation"
            className="p-2 rounded-full bg-primary text-primary-foreground hover:opacity-90 transition-opacity shadow-lg">
            <Plus className="w-5 h-5" />
          </button>
          {showNewMenu && (
            <div className="absolute right-0 top-10 z-30 bg-card border border-border rounded-xl shadow-xl overflow-hidden w-44">
              <button onClick={() => { setShowNewChat(true); setShowNewMenu(false); }}
                className="w-full flex items-center gap-3 px-4 py-3 hover:bg-secondary/60 text-sm text-foreground">
                <MessageCircle className="w-4 h-4 text-primary" /> New Chat
              </button>
              <button onClick={() => { setShowNewGroup(true); setShowNewMenu(false); }}
                className="w-full flex items-center gap-3 px-4 py-3 hover:bg-secondary/60 text-sm text-foreground">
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

      {/* Chats list */}
      <motion.div
        className="flex-1 overflow-y-auto"
        style={{ y: pullY }}
        drag="y"
        dragConstraints={{ top: 0, bottom: 0 }}
        dragElastic={{ top: 0.3, bottom: 0 }}
        onDragEnd={handleDragEnd}
        dragDirectionLock
      >
        <div style={{ paddingBottom: 'max(1rem, env(safe-area-inset-bottom))' }}>
          {/* Direct Messages */}
          <button onClick={() => setDmsExpanded(v => !v)}
            className="w-full flex items-center gap-2 px-4 py-2 text-xs font-semibold text-muted-foreground uppercase tracking-wide hover:bg-secondary/40">
            {dmsExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
            Direct Messages
          </button>
          {dmsExpanded && (
            filterConvs(dms).length === 0
              ? <div className="px-4 py-3 text-xs text-muted-foreground">No direct messages yet</div>
              : filterConvs(dms).map(c => (
                <ContactItem key={c.id} conversation={c} isActive={activeId === c.id}
                  onClick={() => onSelect(c.id)} currentUserEmail={currentUser?.email} />
              ))
          )}

          {/* Groups */}
          <button onClick={() => setGroupsExpanded(v => !v)}
            className="w-full flex items-center gap-2 px-4 py-2 text-xs font-semibold text-muted-foreground uppercase tracking-wide hover:bg-secondary/40 mt-1">
            {groupsExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
            Groups
          </button>
          {groupsExpanded && (
            filterConvs(groups).length === 0
              ? <div className="px-4 py-3 text-xs text-muted-foreground">No groups yet</div>
              : filterConvs(groups).map(c => (
                <ContactItem key={c.id} conversation={c} isActive={activeId === c.id}
                  onClick={() => onSelect(c.id)} currentUserEmail={currentUser?.email} />
              ))
          )}
        </div>
      </motion.div>

      <NewChatDialog open={showNewChat} onClose={() => setShowNewChat(false)} currentUser={currentUser} onCreated={onSelect} />
      <NewGroupDialog open={showNewGroup} onClose={() => setShowNewGroup(false)} currentUser={currentUser} onCreated={onSelect} />
    </div>
  );
}