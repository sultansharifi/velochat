import { useState, useEffect } from 'react';
import { base44 } from '@/api/base44Client';
import ChatSidebar from '../components/chat/ChatSidebar';
import ChatWindow from '../components/chat/ChatWindow';
import SetupProfile from '../components/chat/SetupProfile';
import VerifyPassword from '../components/chat/VerifyPassword';
import { Loader2 } from 'lucide-react';

export default function ChatApp() {
  const [currentUser, setCurrentUser] = useState(null);
  const [conversations, setConversations] = useState([]);
  const [activeConvId, setActiveConvId] = useState(null);
  const [loading, setLoading] = useState(true);
  const [showSidebar, setShowSidebar] = useState(true);
  const [authState, setAuthState] = useState('loading'); // 'loading' | 'setup' | 'verify' | 'ready'

  useEffect(() => {
    async function init() {
      const user = await base44.auth.me();
      setCurrentUser(user);

      if (!user.profile_setup_done) {
        setAuthState('setup');
        setLoading(false);
        return;
      }

      const verified = sessionStorage.getItem('chat_verified');
      if (!verified) {
        setAuthState('verify');
        setLoading(false);
        return;
      }

      const convs = await base44.entities.Conversation.filter(
        { participant_emails: user.email },
        '-last_message_time',
        50
      );
      setConversations(convs);
      setAuthState('ready');
      setLoading(false);
    }
    init();
  }, []);

  // Subscribe to conversation updates
  useEffect(() => {
    const unsubscribe = base44.entities.Conversation.subscribe((event) => {
      if (event.type === 'create') {
        setConversations(prev => [event.data, ...prev]);
      } else if (event.type === 'update') {
        setConversations(prev => {
          const updated = prev.map(c => c.id === event.id ? event.data : c);
          return updated.sort((a, b) => 
            new Date(b.last_message_time || 0) - new Date(a.last_message_time || 0)
          );
        });
      } else if (event.type === 'delete') {
        setConversations(prev => prev.filter(c => c.id !== event.id));
      }
    });
    return unsubscribe;
  }, []);

  const handleSelectConversation = (id) => {
    setActiveConvId(id);
    setShowSidebar(false); // On mobile, hide sidebar when selecting chat
  };

  const handleBack = () => {
    setShowSidebar(true);
    setActiveConvId(null);
  };

  const handleSetupComplete = async () => {
    const user = await base44.auth.me();
    setCurrentUser(user);
    const convs = await base44.entities.Conversation.filter(
      { participant_emails: user.email },
      '-last_message_time',
      50
    );
    setConversations(convs);
    setAuthState('ready');
  };

  const activeConversation = conversations.find(c => c.id === activeConvId);

  if (loading) {
    return (
      <div className="h-screen flex items-center justify-center bg-background">
        <div className="flex flex-col items-center gap-3">
          <Loader2 className="w-8 h-8 animate-spin text-primary" />
          <span className="text-sm text-muted-foreground">Loading chats...</span>
        </div>
      </div>
    );
  }

  if (authState === 'setup') {
    return <SetupProfile onComplete={handleSetupComplete} />;
  }

  if (authState === 'verify') {
    return (
      <VerifyPassword
        userName={currentUser?.display_name || currentUser?.full_name || currentUser?.email}
        correctPassword={currentUser?.app_password}
        onVerified={handleSetupComplete}
      />
    );
  }

  return (
    <div className="h-screen flex bg-background overflow-hidden">
      {/* Sidebar */}
      <div className={`
        w-full md:w-[380px] lg:w-[420px] flex-shrink-0 h-full
        ${showSidebar ? 'block' : 'hidden md:block'}
      `}>
        <ChatSidebar
          conversations={conversations}
          activeId={activeConvId}
          onSelect={handleSelectConversation}
          currentUser={currentUser}
        />
      </div>

      {/* Chat Window */}
      <div className={`
        flex-1 h-full
        ${!showSidebar ? 'block' : 'hidden md:block'}
      `}>
        <ChatWindow
          conversationId={activeConvId}
          conversation={activeConversation}
          currentUser={currentUser}
          onBack={handleBack}
        />
      </div>
    </div>
  );
}