import { useState, useEffect } from 'react';
import { useNavigate, useParams, useLocation } from 'react-router-dom';
import { base44 } from '@/api/base44Client';
import SetupProfile from '../components/chat/SetupProfile';
import VerifyPassword from '../components/chat/VerifyPassword';
import WelcomeScreen from '../components/chat/WelcomeScreen';
import BottomNav from '../components/chat/BottomNav';
import ChatsTab from './tabs/ChatsTab';
import ContactsTab from './tabs/ContactsTab';
import CallsTab from './tabs/CallsTab';
import SettingsTab from './tabs/SettingsTab';
import { Loader2 } from 'lucide-react';
import { toast } from 'sonner';
import IncomingCallModal from '../components/chat/IncomingCallModal.jsx';

export default function ChatApp() {
  const navigate = useNavigate();
  const { id: activeConvId } = useParams();
  const location = useLocation();

  const [currentUser, setCurrentUser] = useState(null);
  const [conversations, setConversations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [authState, setAuthState] = useState('loading');
  const [incomingCall, setIncomingCall] = useState(null);

  const activeTab = (() => {
    if (location.pathname.startsWith('/contacts')) return 'contacts';
    if (location.pathname.startsWith('/calls')) return 'calls';
    if (location.pathname.startsWith('/settings')) return 'settings';
    return 'chats';
  })();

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
    init().catch(() => {
      setAuthState('unauthenticated');
      setLoading(false);
    });
  }, []);

  useEffect(() => {
    if (!currentUser) return;
    const unsub = base44.entities.CallSignal.subscribe((event) => {
      if (event.type !== 'create' && event.type !== 'update') return;
      const d = event.data;
      if (!d) return;
      if (d.callee_email === currentUser.email && d.status === 'pending') {
        setIncomingCall(d);
      } else if (incomingCall && event.id === incomingCall.id && (d.status === 'ended' || d.status === 'rejected')) {
        setIncomingCall(null);
      }
    });
    return unsub;
  }, [currentUser, incomingCall]);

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
    try {
      const convs = await base44.entities.Conversation.filter(
        { participant_emails: currentUser.email },
        '-last_message_time',
        50
      );
      setConversations(convs);
    } catch (err) {
      console.error('Failed to refresh conversations:', err);
      toast.error('Could not refresh conversations. Please try again.');
    }
  };

  const handleSelectConversation = (id) => {
    navigate(`/chat/${id}`);
  };

  const handleBack = () => navigate('/');

  const handleSetupComplete = async () => {
    try {
      const user = await base44.auth.me();
      setCurrentUser(user);
      const convs = await base44.entities.Conversation.filter(
        { participant_emails: user.email },
        '-last_message_time',
        50
      );
      setConversations(convs);
      setAuthState('ready');
    } catch (err) {
      console.error('Failed to finish setup:', err);
      toast.error('Something went wrong loading your chats. Please try again.');
    }
  };

  const totalUnread = conversations.reduce((sum, c) => sum + (c.unread_count || 0), 0);

  if (loading) {
    return (
      <div className="h-screen flex items-center justify-center bg-background">
        <div className="flex flex-col items-center gap-3">
          <Loader2 className="w-8 h-8 animate-spin text-primary" />
          <span className="text-sm text-muted-foreground">Loading...</span>
        </div>
      </div>
    );
  }

  if (authState === 'unauthenticated') return <WelcomeScreen />;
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
    <div
      className="h-screen flex flex-col bg-background overflow-hidden"
      style={{ paddingTop: 'env(safe-area-inset-top)' }}
    >
      {/* Main content area */}
      <div className="flex-1 overflow-hidden flex flex-col min-h-0">
        {activeTab === 'chats' && (
          <ChatsTab
            conversations={conversations}
            activeConvId={activeConvId}
            currentUser={currentUser}
            onSelect={handleSelectConversation}
            onBack={handleBack}
            onRefresh={handleRefresh}
          />
        )}
        {activeTab === 'contacts' && (
          <ContactsTab
            currentUser={currentUser}
            conversations={conversations}
            onOpenChat={(id) => { handleSelectConversation(id); }}
          />
        )}
        {activeTab === 'calls' && (
          <CallsTab currentUser={currentUser} />
        )}
        {activeTab === 'settings' && (
          <SettingsTab currentUser={currentUser} />
        )}
      </div>

      {/* Bottom navigation */}
      <BottomNav
        activeTab={activeTab}
        unreadCount={totalUnread}
      />

      {incomingCall && (
        <IncomingCallModal
          signal={incomingCall}
          onClose={() => setIncomingCall(null)}
        />
      )}
    </div>
  );
}