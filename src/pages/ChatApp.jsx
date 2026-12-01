import { useState, useEffect } from 'react';
import { useNavigate, useParams, useLocation } from 'react-router-dom';
import { client } from '@/api/client';
import SetupProfile from '../components/chat/SetupProfile';
import VerifyPassword from '../components/chat/VerifyPassword';
import WelcomeScreen from '../components/chat/WelcomeScreen';
import BottomNav from '../components/chat/BottomNav';
import ChatsTab from './tabs/ChatsTab';
import ContactsTab from './tabs/ContactsTab';
import CallsTab from './tabs/CallsTab';
import SettingsTab from './tabs/SettingsTab';
import { Loader2 } from 'lucide-react';
import IncomingCallModal from '../components/chat/IncomingCallModal.jsx';
import CallModal from '../components/chat/CallModal.jsx';
import { CallContext } from '@/lib/callContext';

export default function ChatApp() {
  const navigate = useNavigate();
  const { id: activeConvId } = useParams();
  const location = useLocation();

  const [currentUser, setCurrentUser] = useState(null);
  const [conversations, setConversations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [authState, setAuthState] = useState('loading');
  const [incomingCall, setIncomingCall] = useState(null);
  const [outgoingCall, setOutgoingCall] = useState(null);

  const activeTab = (() => {
    if (location.pathname.startsWith('/contacts')) return 'contacts';
    if (location.pathname.startsWith('/calls')) return 'calls';
    if (location.pathname.startsWith('/settings')) return 'settings';
    return 'chats';
  })();

  useEffect(() => {
    async function init() {
      const user = await client.auth.me();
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

      const convs = await client.entities.Conversation.filter(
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
    const unsub = client.entities.CallSignal.subscribe((event) => {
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

  // Fallback for incoming calls: Realtime can silently drop (sleeping tab,
  // flaky mobile network), and then calls to this device would never ring.
  // Poll for a recent pending call addressed to us.
  useEffect(() => {
    if (!currentUser) return;
    let stopped = false;
    const poll = async () => {
      if (stopped || incomingCall) return;
      try {
        const rows = await client.entities.CallSignal.filter(
          { callee_email: currentUser.email, status: 'pending' }, '-created_date', 1);
        const s = rows?.[0];
        // Callers end unanswered calls after RING_TIMEOUT_MS, so a pending row
        // is normally fresh. The wide window only guards against old rows from
        // crashed callers; it must tolerate a phone clock that is minutes off,
        // which is common across countries and broke ringing with a 45 s window.
        const age = s ? Math.abs(Date.now() - new Date(s.created_date).getTime()) : Infinity;
        if (!stopped && s && age < 10 * 60 * 1000) {
          console.info('[calls] incoming call found by polling');
          setIncomingCall(s);
        }
      } catch { /* network hiccup; try again next tick */ }
    };
    const t = setInterval(poll, 3000);
    return () => { stopped = true; clearInterval(t); };
  }, [currentUser, incomingCall]);

  useEffect(() => {
    const unsubscribe = client.entities.Conversation.subscribe((event) => {
      if (event.type === 'create') {
        setConversations(prev => [event.data, ...prev]);
      } else if (event.type === 'update') {
        setConversations(prev => {
          const updated = prev.map(c => c.id === event.id ? event.data : c);
          return updated.sort((a, b) =>
            new Date(b.last_message_time || 0).getTime() - new Date(a.last_message_time || 0).getTime()
          );
        });
      } else if (event.type === 'delete') {
        setConversations(prev => prev.filter(c => c.id !== event.id));
      }
    });
    return unsubscribe;
  }, []);

  // Two grey ticks: while the app is open, tell the server that messages
  // waiting for me have reached this device. Runs on new-message events and
  // on a slow timer in case realtime is down.
  useEffect(() => {
    if (authState !== 'ready' || !currentUser) return;
    let busy = false;
    let again = false;
    const mark = () => {
      if (busy) { again = true; return; }
      busy = true;
      client.chat.markDelivered()
        .catch(() => {})
        .finally(() => {
          busy = false;
          if (again) { again = false; mark(); }
        });
    };
    mark();
    const me = currentUser.email?.toLowerCase();
    const unsubMsg = client.entities.Message.subscribe((event) => {
      if (event.type === 'create' && event.data?.sender_email?.toLowerCase() !== me) mark();
    });
    const unsubConv = client.entities.Conversation.subscribe((event) => {
      if (event.type !== 'delete' && event.data?.last_sender_email?.toLowerCase() !== me) mark();
    });
    const t = setInterval(mark, 10000);
    return () => { clearInterval(t); unsubMsg(); unsubConv(); };
  }, [authState, currentUser]);

  const handleRefresh = async () => {
    if (!currentUser) return;
    const convs = await client.entities.Conversation.filter(
      { participant_emails: currentUser.email },
      '-last_message_time',
      50
    );
    setConversations(convs);
  };

  useEffect(() => {
    const reload = () => { handleRefresh(); };
    window.addEventListener('velochat:conversations-changed', reload);
    return () => window.removeEventListener('velochat:conversations-changed', reload);
  });

  const handleSelectConversation = (id) => {
    navigate(`/chat/${id}`);
  };

  const handleBack = () => navigate('/');

  const handleSetupComplete = async () => {
    const user = await client.auth.me();
    setCurrentUser(user);
    const convs = await client.entities.Conversation.filter(
      { participant_emails: user.email },
      '-last_message_time',
      50
    );
    setConversations(convs);
    setAuthState('ready');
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
        onVerified={handleSetupComplete}
      />
    );
  }

  return (
    <CallContext.Provider value={setOutgoingCall}>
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
      {outgoingCall && (
        <CallModal
          type={outgoingCall.type}
          contactName={outgoingCall.contactName}
          contactEmail={outgoingCall.contactEmail}
          currentUser={currentUser}
          onEnd={() => setOutgoingCall(null)}
        />
      )}
    </CallContext.Provider>
  );
}