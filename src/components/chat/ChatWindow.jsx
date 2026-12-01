import { useState, useEffect, useRef } from 'react';
import { useStartCall } from '@/lib/callContext';
import { motion, useMotionValue, animate } from 'framer-motion';
import { client } from '@/api/client';
import ChatHeader from './ChatHeader';
import MessageBubble from './MessageBubble';
import MessageInput from './MessageInput';
import MediaPreview from './MediaPreview';
import AddMemberDialog from './AddMemberDialog';
import GroupMembersDialog from './GroupMembersDialog';
import CallModal from './CallModal.jsx';
import VoiceRecorder from './VoiceRecorder';
import { Loader2 } from 'lucide-react';

// Merge freshly fetched messages (server truth) with the current state,
// keeping any optimistic "temp-" messages that the server hasn't returned yet.
// Used by the polling / focus fallback so messages show up even when the
// realtime WebSocket is unavailable.
function mergeMessages(prev, fetched) {
  const pendingTemps = prev.filter(m =>
    typeof m.id === 'string' &&
    m.id.startsWith('temp-') &&
    !fetched.some(f =>
      f.sender_email === m.sender_email && f.content === m.content
    )
  );
  return [...fetched, ...pendingTemps];
}

export default function ChatWindow({ conversationId, conversation, currentUser, onBack }) {
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(false);
  const [sending, setSending] = useState(false);
  const [pendingFile, setPendingFile] = useState(null);
  const [activeCall, setActiveCall] = useState(null);
  const appStartCall = useStartCall();
  // Prefer the app-level call so it survives leaving this chat.
  const startCall = (type) => (appStartCall
    ? appStartCall({ type, contactName, contactEmail })
    : setActiveCall(type));
  const [showVoiceRecorder, setShowVoiceRecorder] = useState(false);
  const [showAddMember, setShowAddMember] = useState(false);
  const [showMembers, setShowMembers] = useState(false);
  const bottomRef = useRef(null);
  const pullY = useMotionValue(0);

  useEffect(() => {
    loadMessages();
  }, [conversationId]);

  // Subscribe to real-time message updates
  useEffect(() => {
    const unsubscribe = client.entities.Message.subscribe((event) => {
      if (event.data?.conversation_id !== conversationId) return;
      if (event.type === 'create') {
        setMessages(prev => {
          // Skip if already exists (real message)
          if (prev.some(m => m.id === event.data.id)) return prev;
          // If own message, only replace temp — never add a new one
          if (event.data.sender_email === currentUser?.email) {
            const tempIdx = prev.findIndex(m =>
              m.id?.startsWith('temp-') &&
              m.sender_email === event.data.sender_email &&
              m.content === event.data.content
            );
            if (tempIdx !== -1) {
              const next = [...prev];
              next[tempIdx] = event.data;
              return next;
            }
            // No temp found — own message already handled by handleSend, skip
            return prev;
          }
          // Message from another user — always add
          return [...prev, event.data];
        });
      } else if (event.type === 'update') {
        setMessages(prev => prev.map(m => m.id === event.id ? event.data : m));
      } else if (event.type === 'delete') {
        setMessages(prev => prev.filter(m => m.id !== event.id));
      }
    });
    return unsubscribe;
  }, [conversationId]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  // Fallback so messages arrive without a manual refresh even when the
  // realtime WebSocket can't connect: poll every few seconds and also
  // refresh instantly whenever the tab regains focus.
  useEffect(() => {
    if (!conversationId) return;

    const refresh = () => {
      if (document.visibilityState === 'hidden') return;
      client.entities.Message
        .filter({ conversation_id: conversationId }, 'created_date', 100)
        .then((fetched) => {
          setMessages((prev) => mergeMessages(prev, fetched));
        })
        .catch(() => {});
    };

    const intervalId = setInterval(refresh, 3000);
    const onVisible = () => {
      if (document.visibilityState === 'visible') refresh();
    };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', refresh);

    return () => {
      clearInterval(intervalId);
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', refresh);
    };
  }, [conversationId]);

  const loadMessages = () => {
    if (!conversationId) return;
    setLoading(true);
    client.entities.Message.filter({ conversation_id: conversationId }, 'created_date', 100)
      .then(setMessages)
      .finally(() => setLoading(false));
  };

  const handleSend = async (content) => {
    if (sending) return;
    setSending(true);
    const tempId = `temp-${Date.now()}-${Math.random()}`;
    const optimistic = {
      id: tempId,
      conversation_id: conversationId,
      sender_email: currentUser.email,
      sender_name: currentUser.full_name || currentUser.email,
      content,
      message_type: 'text',
      read_by: [currentUser.email],
      created_date: new Date().toISOString(),
    };
    setMessages(prev => [...prev, optimistic]);

    const msg = await client.entities.Message.create({
      conversation_id: conversationId,
      sender_email: currentUser.email,
      sender_name: currentUser.full_name || currentUser.email,
      content,
      message_type: 'text',
      read_by: [currentUser.email],
    });

    // Replace temp with real message (subscription may also do this, but ensure it's replaced)
    setMessages(prev => prev.map(m => m.id === tempId ? msg : m));

    await client.entities.Conversation.update(conversationId, {
      last_message: content,
      last_message_time: new Date().toISOString(),
      last_sender_email: currentUser.email,
    });

    setSending(false);
  };

  const handleSendMedia = async (file, caption) => {
    const isVideo = file.type.startsWith('video/');
    const { file_url } = await client.integrations.Core.UploadFile({ file });
    const content = caption || (isVideo ? '🎥 Video' : '🖼 Image');
    const msg = await client.entities.Message.create({
      conversation_id: conversationId,
      sender_email: currentUser.email,
      sender_name: currentUser.full_name || currentUser.email,
      content,
      message_type: isVideo ? 'video' : 'image',
      file_url,
      read_by: [currentUser.email],
    });
    setMessages(prev => [...prev, msg]);
    await client.entities.Conversation.update(conversationId, {
      last_message: content,
      last_message_time: new Date().toISOString(),
      last_sender_email: currentUser.email,
    });
    setPendingFile(null);
  };

  const handleSendVoice = async (file, duration) => {
    const { file_url } = await client.integrations.Core.UploadFile({ file });
    const content = `🎤 Voice message (${Math.floor(duration / 60)}:${String(duration % 60).padStart(2, '0')})`;
    const msg = await client.entities.Message.create({
      conversation_id: conversationId,
      sender_email: currentUser.email,
      sender_name: currentUser.full_name || currentUser.email,
      content,
      message_type: 'audio',
      file_url,
      read_by: [currentUser.email],
    });
    setMessages(prev => [...prev, msg]);
    await client.entities.Conversation.update(conversationId, {
      last_message: content,
      last_message_time: new Date().toISOString(),
      last_sender_email: currentUser.email,
    });
    setShowVoiceRecorder(false);
  };

  const handlePullRefresh = async () => {
    await client.entities.Message.filter({ conversation_id: conversationId }, 'created_date', 100)
      .then(setMessages);
    animate(pullY, 0, { type: 'spring', stiffness: 300, damping: 30 });
  };

  const contactName = conversation?.is_group
    ? (conversation.group_name || 'Group')
    : (conversation?.participant_names?.find((_, i) =>
        conversation?.participant_emails?.[i] !== currentUser?.email
      ) || conversation?.participant_names?.[0] || 'Unknown');

  const contactEmail = conversation?.participant_emails?.find(e => e !== currentUser?.email) || '';

  if (!conversationId) {
    return (
      <div className="h-full flex items-center justify-center bg-secondary/30">
        <div className="text-center">
          <div className="w-24 h-24 rounded-full bg-primary/10 flex items-center justify-center mx-auto mb-4">
            <svg width="48" height="48" viewBox="0 0 24 24" fill="none" className="text-primary">
              <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
            </svg>
          </div>
          <h3 className="text-lg font-semibold text-foreground mb-1">Select a chat</h3>
          <p className="text-sm text-muted-foreground">Choose a conversation to start messaging</p>
        </div>
      </div>
    );
  }

  // Group messages by date
  const groupedMessages = [];
  let lastDate = '';
  messages.forEach(msg => {
    const date = msg.created_date ? new Date(msg.created_date).toLocaleDateString() : '';
    if (date !== lastDate) {
      groupedMessages.push({ type: 'date', date });
      lastDate = date;
    }
    groupedMessages.push({ type: 'message', data: msg });
  });

  return (
    <div className="h-full flex flex-col bg-background relative">
      <ChatHeader
        conversation={conversation}
        currentUserEmail={currentUser?.email}
        onBack={onBack}
        onVoiceCall={() => startCall('voice')}
        onVideoCall={() => startCall('video')}
        onAddMember={() => setShowAddMember(true)}
        onShowMembers={() => setShowMembers(true)}
      />

      <motion.div
        className="flex-1 overflow-y-auto px-4 py-3"
        style={{
          backgroundImage: 'url("data:image/svg+xml,%3Csvg width=\'60\' height=\'60\' viewBox=\'0 0 60 60\' xmlns=\'http://www.w3.org/2000/svg\'%3E%3Cg fill=\'none\' fill-rule=\'evenodd\'%3E%3Cg fill=\'%239C92AC\' fill-opacity=\'0.03\'%3E%3Cpath d=\'M36 34v-4h-2v4h-4v2h4v4h2v-4h4v-2h-4zm0-30V0h-2v4h-4v2h4v4h2V6h4V4h-4zM6 34v-4H4v4H0v2h4v4h2v-4h4v-2H6zM6 4V0H4v4H0v2h4v4h2V6h4V4H6z\'/%3E%3C/g%3E%3C/g%3E%3C/svg%3E")',
          paddingBottom: 'env(safe-area-inset-bottom)',
          y: pullY,
        }}
        drag="y"
        dragConstraints={{ top: 0, bottom: 0 }}
        dragElastic={{ top: 0.3, bottom: 0 }}
        onDragEnd={async () => {
          if (pullY.get() > 55) await handlePullRefresh();
          else animate(pullY, 0, { type: 'spring', stiffness: 300, damping: 30 });
        }}
        dragDirectionLock
      >
        <div className="max-w-3xl mx-auto">
          {loading ? (
            <div className="flex justify-center py-8">
              <Loader2 className="w-6 h-6 animate-spin text-primary" />
            </div>
          ) : (
            <>
              {groupedMessages.map((item, idx) => {
                if (item.type === 'date') {
                  return (
                    <div key={`date-${idx}`} className="flex justify-center my-3">
                      <span className="px-3 py-1 rounded-full bg-secondary/80 text-xs text-muted-foreground font-medium shadow-sm">
                        {item.date}
                      </span>
                    </div>
                  );
                }
                const msg = item.data;
                return (
                  <MessageBubble
                    key={msg.id}
                    message={msg}
                    isOwn={msg.sender_email === currentUser?.email}
                  />
                );
              })}
              {messages.length === 0 && !loading && (
                <div className="text-center py-12 text-muted-foreground text-sm">
                  No messages yet. Say hello! 👋
                </div>
              )}
            </>
          )}
          <div ref={bottomRef} />
        </div>
      </motion.div>

      {showVoiceRecorder ? (
        <div className="px-3 py-2 bg-card border-t border-border">
          <VoiceRecorder
            onSend={handleSendVoice}
            onCancel={() => setShowVoiceRecorder(false)}
          />
        </div>
      ) : (
        <MessageInput
          onSend={handleSend}
          onFileSelect={setPendingFile}
          onStartVoice={() => setShowVoiceRecorder(true)}
          disabled={sending}
        />
      )}

      {pendingFile && (
        <MediaPreview
          file={pendingFile}
          onSend={handleSendMedia}
          onCancel={() => setPendingFile(null)}
        />
      )}

      {showAddMember && (
        <AddMemberDialog
          open={showAddMember}
          onClose={() => setShowAddMember(false)}
          conversation={conversation}
          onAdded={loadMessages}
        />
      )}

      {showMembers && (
        <GroupMembersDialog
          open={showMembers}
          onClose={() => setShowMembers(false)}
          conversation={conversation}
          currentUserEmail={currentUser?.email}
          onChanged={loadMessages}
          onLeft={() => {
            // A member who left can no longer read the group, so the server
            // sends them no update; ask the chat list to reload instead.
            window.dispatchEvent(new Event('velochat:conversations-changed'));
            onBack?.();
          }}
        />
      )}

      {activeCall && (
        <CallModal
          type={activeCall}
          contactName={contactName}
          contactEmail={contactEmail}
          currentUser={currentUser}
          onEnd={() => setActiveCall(null)}
        />
      )}
    </div>
  );
}