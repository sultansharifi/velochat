import { Users, Phone, MessageCircle, Settings } from 'lucide-react';

const tabs = [
  { id: 'contacts', label: 'Contacts', icon: Users },
  { id: 'calls', label: 'Calls', icon: Phone },
  { id: 'chats', label: 'Chats', icon: MessageCircle },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function BottomNav({ activeTab, onTabChange, unreadCount }) {
  return (
    <div
      className="flex bg-card border-t border-border flex-shrink-0"
      style={{ paddingBottom: 'env(safe-area-inset-bottom)' }}
    >
      {tabs.map(({ id, label, icon: Icon }) => (
        <button
          key={id}
          onClick={() => onTabChange(id)}
          className={`flex-1 flex flex-col items-center gap-0.5 py-2 relative transition-colors ${
            activeTab === id ? 'text-primary' : 'text-muted-foreground'
          }`}
        >
          <div className="relative">
            <Icon className="w-5 h-5" />
            {id === 'chats' && unreadCount > 0 && (
              <span className="absolute -top-1.5 -right-2 bg-red-500 text-white text-[9px] font-bold rounded-full min-w-[16px] h-4 flex items-center justify-center px-1 leading-none">
                {unreadCount > 99 ? '99+' : unreadCount}
              </span>
            )}
          </div>
          <span className="text-[10px] font-medium leading-none">{label}</span>
          {activeTab === id && (
            <span className="absolute bottom-0 left-1/2 -translate-x-1/2 w-8 h-0.5 bg-primary rounded-full" />
          )}
        </button>
      ))}
    </div>
  );
}