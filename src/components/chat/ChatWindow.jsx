import { useState, useEffect, useRef } from 'react';
import { useStartCall } from '@/lib/callContext';
import { motion, useMotionValue, animate } from 'framer-motion';
import { client } from '@/api/client';
import ChatHeader from './ChatHeader';
import MessageBubble from './MessageBubble';
import MessageInput from './MessageInput';
import MediaPreview from './MediaPreview';
import PinnedBar from './PinnedBar';
import { messageStatus } from '@/lib/messageStatus';
import AddMemberDialog from './AddMemberDialog';
import GroupMembersDialog from './GroupMembersDialog';
import CallModal from './CallModal.jsx';
import VoiceRecorder from './VoiceRecorder';
import { Loader2 } from 'lucide-react';
import { toast } from '@/components/ui/use-toast';
import { MissingKeysError } from '@/lib/e2ee';
import { EXPIRING_KINDS } from '@/lib/mediaExpiry';
import EncryptionNotice from './EncryptionNotice';
import SafetyNumberDialog from './SafetyNumberDialog';
import { PAGE_SIZE, mergePage, olderCursor, toChronological } from '@/lib/messagePaging';

export default function ChatWindow({ conversationId, conversation, currentUser, onBack }) {
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState(false);
  const [hasOlder, setHasOlder] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [sending, setSending] = useState(false);
  const [pendingFile, setPendingFile] = useState(null);
  const [activeCall, setActiveCall] = useState(null);
  const appStartCall = useStartCall();
  // Prefer the app-level call so it survives leaving this chat.
  const startCall = (type) => (appStartCall
    ? appStartCall({ type, contactName, contactEmail })
    : setActiveCall(type));
  const [showVoiceRecorder, setShowVoiceRecorder] = useState(false);
  const [replyTo, setReplyTo] = useState(null);
  const [pinnedIds, setPinnedIds] = useState(conversation?.pinned_message_ids || []);
  const [pinIndex, setPinIndex] = useState(0);
  const [highlightedId, setHighlightedId] = useState(null);
  // Quoted or pinned messages that are older than the loaded page.
  const [extraMessages, setExtraMessages] = useState({});
  const requestedIds = useRef(new Set());
  const markingRead = useRef(false);
  const lastMessageId = useRef(null);
  const [showAddMember, setShowAddMember] = useState(false);
  const [showMembers, setShowMembers] = useState(false);
  const [showSafety, setShowSafety] = useState(false);
  const bottomRef = useRef(null);
  const pullY = useMotionValue(0);
  const myEmail = currentUser?.email?.toLowerCase();

  useEffect(() => {
    loadMessages();
    setReplyTo(null);
    setPinIndex(0);
    setExtraMessages({});
    requestedIds.current = new Set();
    lastMessageId.current = null;
  }, [conversationId]);

  // Pins come with the conversation (realtime) and from the poll below.
  const pinnedKey = (conversation?.pinned_message_ids || []).join(',');
  useEffect(() => {
    setPinnedIds(conversation?.pinned_message_ids || []);
  }, [conversationId, pinnedKey]);

  // Blue ticks: while this chat is on screen, tell the server I've read it.
  useEffect(() => {
    if (!conversationId || !myEmail) return;
    const markRead = () => {
      if (document.visibilityState !== 'visible' || markingRead.current) return;
      const unread = messages.some(m =>
        !String(m.id).startsWith('temp-') &&
        m.sender_email?.toLowerCase() !== myEmail &&
        !(m.read_by || []).some(e => e?.toLowerCase() === myEmail)
      );
      if (!unread) return;
      markingRead.current = true;
      client.chat.markRead(conversationId)
        .catch(() => {})
        .finally(() => { markingRead.current = false; });
    };
    markRead();
    document.addEventListener('visibilitychange', markRead);
    window.addEventListener('focus', markRead);
    return () => {
      document.removeEventListener('visibilitychange', markRead);
      window.removeEventListener('focus', markRead);
    };
  }, [conversationId, myEmail, messages]);

  // Load quoted / pinned messages that aren't in the loaded page.
  useEffect(() => {
    if (!conversationId) return;
    const have = new Set(messages.map(m => m.id));
    const wanted = [
      ...messages.map(m => m.reply_to_id).filter(Boolean),
      ...pinnedIds,
    ].filter(id => !have.has(id) && !requestedIds.current.has(id));
    if (wanted.length === 0) return;
    const ids = [...new Set(wanted)];
    ids.forEach(id => requestedIds.current.add(id));
    client.entities.Message.filter({ id: ids })
      .then(rows => {
        setExtraMessages(prev => {
          const next = { ...prev };
          rows.forEach(r => { next[r.id] = r; });
          ids.forEach(id => { if (!next[id]) next[id] = null; });
          return next;
        });
      })
      .catch(() => ids.forEach(id => requestedIds.current.delete(id)));
  }, [conversationId, messages, pinnedIds]);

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

  // Scroll down only when a new message arrives, not on every status
  // update, so reading older messages or jumping to a pin isn't undone.
  useEffect(() => {
    const last = messages[messages.length - 1];
    const key = last ? `${messages.length}:${last.id}` : null;
    if (key && key !== lastMessageId.current) {
      bottomRef.current?.scrollIntoView({ behavior: lastMessageId.current ? 'smooth' : 'auto' });
    }
    lastMessageId.current = key;
  }, [messages]);

  // Fallback so messages arrive without a manual refresh even when the
  // realtime WebSocket can't connect: poll every few seconds and also
  // refresh instantly whenever the tab regains focus.
  useEffect(() => {
    if (!conversationId) return;

    const refresh = () => {
      if (document.visibilityState === 'hidden') return;
      client.entities.Message.page(conversationId)
        .then((rows) => {
          setMessages((prev) => mergePage(prev, toChronological(rows)));
        })
        .catch(() => {});
      client.entities.Conversation.get(conversationId)
        .then((c) => setPinnedIds(c?.pinned_message_ids || []))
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
    setLoadError(false);
    client.entities.Message.page(conversationId)
      .then((rows) => {
        setMessages(toChronological(rows));
        setHasOlder(rows.length === PAGE_SIZE);
      })
      .catch(() => setLoadError(true))
      .finally(() => setLoading(false));
  };

  const loadOlder = async () => {
    const before = olderCursor(messages);
    if (!before || loadingOlder) return;
    setLoadingOlder(true);
    try {
      const rows = await client.entities.Message.page(conversationId, { before });
      setMessages((prev) => mergePage(prev, toChronological(rows)));
      setHasOlder(rows.length === PAGE_SIZE);
    } catch {
      // Keep the button so the user can try again.
    } finally {
      setLoadingOlder(false);
    }
  };

  const senderName = currentUser?.full_name || currentUser?.email;

  // Encrypted on this device before anything is sent (src/lib/e2ee).
  const sendEncrypted = async (payload, replyToId) => {
    try {
      const { message, unreadableBy } = await client.chat.send(
        { ...conversation, id: conversationId }, payload, { senderName, replyToId }
      );
      if (unreadableBy?.length) {
        toast({
          title: 'Some members cannot read this yet',
          description: `${unreadableBy.join(', ')} must open the updated Velochat once before they can read new messages.`,
        });
      }
      return message;
    } catch (err) {
      console.error('[chat] send failed', err);
      toast({
        variant: 'destructive',
        title: 'Message not sent',
        description: err instanceof MissingKeysError
          ? `${err.emails.join(', ')} must open the updated Velochat once so messages can be encrypted for them.`
          : 'Could not encrypt or send the message. Check your connection and try again.',
      });
      return null;
    }
  };

  const handleSend = async (content) => {
    if (sending) return;
    setSending(true);
    const tempId = `temp-${Date.now()}-${Math.random()}`;
    const replyToId = takeReply();
    const optimistic = {
      id: tempId,
      conversation_id: conversationId,
      sender_email: currentUser.email,
      sender_name: senderName,
      content,
      message_type: 'text',
      e2ee_state: 'ok',
      read_by: [currentUser.email],
      reply_to_id: replyToId,
      created_date: new Date().toISOString(),
    };
    setMessages(prev => [...prev, optimistic]);

    const msg = await sendEncrypted({ kind: 'text', text: content }, replyToId);
    if (!msg) {
      setMessages(prev => prev.filter(m => m.id !== tempId));
    } else {
      // The realtime event may already have added it.
      setMessages(prev => (prev.some(m => m.id === msg.id)
        ? prev.filter(m => m.id !== tempId)
        : prev.map(m => m.id === tempId ? msg : m)));
    }
    setSending(false);
  };

  const addSent = (msg) => {
    if (msg) setMessages(prev => (prev.some(m => m.id === msg.id) ? prev : [...prev, msg]));
  };

  const handleSendMedia = async (file, caption) => {
    const isVideo = file.type.startsWith('video/');
    const kind = isVideo ? 'video' : 'image';
    try {
      const encFile = await client.e2ee.encryptAndUpload(file, { temporary: EXPIRING_KINDS.has(kind) });
      addSent(await sendEncrypted(
        { kind, text: caption || '', file: encFile },
        takeReply()
      ));
    } catch (err) {
      console.error('[chat] media upload failed', err);
      toast({ variant: 'destructive', title: 'Not sent', description: 'Could not encrypt or upload the file.' });
    }
    setPendingFile(null);
  };

  const handleSendVoice = async (file, duration) => {
    try {
      const encFile = await client.e2ee.encryptAndUpload(file, { temporary: EXPIRING_KINDS.has('audio') });
      addSent(await sendEncrypted({ kind: 'audio', text: '', file: encFile, duration }, takeReply()));
    } catch (err) {
      console.error('[chat] voice upload failed', err);
      toast({ variant: 'destructive', title: 'Not sent', description: 'Could not encrypt or upload the voice message.' });
    }
    setShowVoiceRecorder(false);
  };

  // Returns the id being replied to and closes the reply bar.
  function takeReply() {
    const id = replyTo && !String(replyTo.id).startsWith('temp-') ? replyTo.id : null;
    setReplyTo(null);
    return id;
  }

  const jumpTo = (id) => {
    const el = document.getElementById(`msg-${id}`);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setHighlightedId(id);
    setTimeout(() => setHighlightedId(h => (h === id ? null : h)), 1600);
  };

  const handleTogglePin = async (message, pin) => {
    const before = pinnedIds;
    setPinnedIds(pin
      ? [message.id, ...before.filter(x => x !== message.id)].slice(0, 3)
      : before.filter(x => x !== message.id));
    setPinIndex(0);
    try {
      const ids = await client.chat.setPinned(conversationId, message.id, pin);
      setPinnedIds(ids || []);
    } catch (err) {
      console.error('[chat] pin failed', err);
      setPinnedIds(before);
    }
  };

  const handlePullRefresh = async () => {
    await client.entities.Message.page(conversationId)
      .then((rows) => setMessages((prev) => mergePage(prev, toChronological(rows))))
      .catch(() => {});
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

  const messageById = { ...extraMessages };
  messages.forEach(m => { messageById[m.id] = m; });
  const isMine = (m) => m?.sender_email?.toLowerCase() === myEmail;
  const replyLabel = replyTo ? (isMine(replyTo) ? 'You' : (replyTo.sender_name || replyTo.sender_email)) : '';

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
        onShowEncryption={() => setShowSafety(true)}
      />

      <PinnedBar
        pins={pinnedIds.map(id => ({ id, message: messageById[id] || null }))}
        index={pinIndex}
        currentUserEmail={currentUser?.email}
        onJump={(id, i) => { jumpTo(id); setPinIndex(i + 1); }}
        onUnpin={(id) => handleTogglePin({ id }, false)}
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
          ) : loadError ? (
            <div className="text-center py-12 text-sm text-muted-foreground">
              Could not load messages.{' '}
              <button onClick={loadMessages} className="text-primary font-medium">Try again</button>
            </div>
          ) : (
            <>
              <EncryptionNotice
                conversation={conversation}
                contactEmail={conversation?.is_group ? null : contactEmail}
                contactName={contactName}
                onVerify={() => setShowSafety(true)}
              />
              {hasOlder && (
                <div className="flex justify-center my-2">
                  <button
                    onClick={loadOlder}
                    disabled={loadingOlder}
                    className="px-3 py-1 rounded-full bg-secondary text-xs text-foreground font-medium flex items-center gap-1"
                  >
                    {loadingOlder && <Loader2 className="w-3 h-3 animate-spin" />}
                    Load older messages
                  </button>
                </div>
              )}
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
                const own = msg.sender_email === currentUser?.email;
                const quoted = msg.reply_to_id ? messageById[msg.reply_to_id] : undefined;
                return (
                  <MessageBubble
                    key={msg.id}
                    message={msg}
                    isOwn={own}
                    status={own ? messageStatus(msg, conversation?.participant_emails) : undefined}
                    senderLabel={conversation?.is_group && !own ? (msg.sender_name || msg.sender_email) : null}
                    replyTo={quoted || null}
                    replyToMissing={quoted === null}
                    isOwnReplyTo={isMine(quoted)}
                    isPinned={pinnedIds.includes(msg.id)}
                    highlighted={highlightedId === msg.id}
                    onReply={setReplyTo}
                    onTogglePin={handleTogglePin}
                    onQuoteClick={jumpTo}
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
          replyTo={replyTo}
          replyToLabel={replyLabel}
          onCancelReply={() => setReplyTo(null)}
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

      {showSafety && (
        <SafetyNumberDialog
          conversation={conversation}
          contactEmail={conversation?.is_group ? null : contactEmail}
          contactName={contactName}
          onClose={() => setShowSafety(false)}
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