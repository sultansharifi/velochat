import { useState, useEffect } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import { base44 } from '@/api/base44Client';
import ChatSidebar from '../components/chat/ChatSidebar';
import ChatWindow from '../components/chat/ChatWindow';
import SetupProfile from '../components/chat/SetupProfile';
import VerifyPassword from '../components/chat/VerifyPassword';
import { Loader2 } from 'lucide-react';

export default function ChatApp() {
  const navigate = useNavigate();
  const { id: activeConvId } = useParams();

  const [currentUser, setCurrentUser] = useState(null);
  const [conversations, setConversations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [authState, setAuthState] = useState('loading');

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

  const handleRefresh = async () => {
    if (!currentUser) return;
    const convs = await base44.entities.Conversation.filter(
      { participant_emails: currentUser.email },
      '-last_message_time',
      50
    );
    setConversations(convs);
  };

  const handleSelectConversation = (id) => {
    navigate(`/chat/${id}`);
  };

  const handleBack = () => {
    navigate('/');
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
  const isMobile = window.innerWidth < 768;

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

  if (authState === 'setup') return <SetupProfile onComplete={handleSetupComplete} />;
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
    <div className="h-screen flex bg-background overflow-hidden" style={{ paddingTop: 'env(safe-area-inset-top)', paddingBottom: 'env(safe-area-inset-bottom)' }}>
      {/* Sidebar — always visible on desktop, hidden on mobile when chat is open */}
      <div className={`w-full md:w-[380px] lg:w-[420px] flex-shrink-0 h-full ${activeConvId ? 'hidden md:block' : 'block'}`}>
        <ChatSidebar
          conversations={conversations}
          activeId={activeConvId}
          onSelect={handleSelectConversation}
          currentUser={currentUser}
          onRefresh={handleRefresh}
        />
      </div>

      {/* Chat Window */}
      <div className={`flex-1 h-full relative overflow-hidden ${activeConvId ? 'block' : 'hidden md:block'}`}>
        <AnimatePresence mode="wait">
          {activeConvId ? (
            <motion.div
              key={activeConvId}
              className="absolute inset-0"
              initial={isMobile ? { x: '100%' } : { opacity: 0 }}
              animate={isMobile ? { x: 0 } : { opacity: 1 }}
              exit={isMobile ? { x: '100%' } : { opacity: 0 }}
              transition={{ type: 'tween', duration: 0.22 }}
            >
              <ChatWindow
                conversationId={activeConvId}
                conversation={activeConversation}
                currentUser={currentUser}
                onBack={handleBack}
              />
            </motion.div>
          ) : (
            <motion.div
              key="empty"
              className="absolute inset-0 flex items-center justify-center bg-secondary/30"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
            >
              <div className="text-center">
                <div className="w-24 h-24 rounded-full bg-primary/10 flex items-center justify-center mx-auto mb-4">
                  <svg width="48" height="48" viewBox="0 0 24 24" fill="none" className="text-primary">
                    <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
                  </svg>
                </div>
                <h3 className="text-lg font-semibold text-foreground mb-1">Select a chat</h3>
                <p className="text-sm text-muted-foreground">Choose a conversation to start messaging</p>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
}