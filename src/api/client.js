import { supabase } from '@/lib/supabase';

import { STORAGE_BUCKET } from '@/lib/media';
import * as e2ee from '@/lib/e2ee';

const MIME_EXTENSIONS = {
  'image/jpeg': 'jpg',
  'image/png': 'png',
  'image/webp': 'webp',
  'image/gif': 'gif',
  'video/mp4': 'mp4',
  'video/webm': 'webm',
  'video/quicktime': 'mov',
  'audio/webm': 'webm',
};

const ARRAY_COLUMNS = {
  conversations: ['participant_emails', 'participant_names'],
  messages: ['read_by'],
  stories: ['viewed_by'],
};

function parseOrder(sort) {
  if (!sort) return null;
  const ascending = !sort.startsWith('-');
  const column = ascending ? sort : sort.slice(1);
  return { column, ascending };
}

function applyFilters(query, table, filters) {
  const arrayCols = ARRAY_COLUMNS[table] || [];
  Object.entries(filters || {}).forEach(([key, value]) => {
    if (value === undefined) return;
    if (arrayCols.includes(key)) {
      query = query.contains(key, Array.isArray(value) ? value : [value]);
    } else if (Array.isArray(value)) {
      query = query.in(key, value);
    } else {
      query = query.eq(key, value);
    }
  });
  return query;
}

function unwrap({ data, error }) {
  if (error) throw error;
  return data;
}

// ---------------------------------------------------------------------------
// Single shared realtime channel.
// The app previously opened a separate channel per table (messages,
// conversations, call_signals, ...). Multiple simultaneous postgres_changes
// channels made the realtime connection fail (CHANNEL_ERROR). Supabase works
// reliably with ONE channel that has several postgres_changes bindings, so we
// register every table on a single channel and fan events out to listeners.
// ---------------------------------------------------------------------------
const REALTIME_TABLES = ['messages', 'conversations', 'call_signals', 'calls'];
const realtimeListeners = {};
REALTIME_TABLES.forEach((t) => { realtimeListeners[t] = new Set(); });

let sharedChannel = null;

function dispatchRealtime(table, payload) {
  const listeners = realtimeListeners[table];
  if (!listeners || listeners.size === 0) return;
  let event;
  if (payload.eventType === 'INSERT') {
    event = { type: 'create', id: payload.new.id, data: payload.new };
  } else if (payload.eventType === 'UPDATE') {
    event = { type: 'update', id: payload.new.id, data: payload.new };
  } else if (payload.eventType === 'DELETE') {
    event = { type: 'delete', id: payload.old.id, data: payload.old };
  } else {
    return;
  }
  listeners.forEach((cb) => {
    try { cb(event); } catch { /* ignore listener errors */ }
  });
}

function ensureSharedChannel() {
  if (sharedChannel) return;
  let channel = supabase.channel('app-realtime');
  REALTIME_TABLES.forEach((table) => {
    channel = channel.on(
      'postgres_changes',
      { event: '*', schema: 'public', table },
      (payload) => dispatchRealtime(table, payload)
    );
  });
  channel.subscribe((status, err) => {
    // eslint-disable-next-line no-console
    console.log('[realtime]', status, err ?? '');
  });
  sharedChannel = channel;
}

function subscribeTable(table, callback) {
  if (!realtimeListeners[table]) {
    // Table not part of the shared channel; nothing to listen to.
    return () => {};
  }
  ensureSharedChannel();
  realtimeListeners[table].add(callback);
  return () => {
    realtimeListeners[table].delete(callback);
  };
}

function createEntity(table) {
  return {
    async filter(filters = {}, sort, limit) {
      let query = applyFilters(supabase.from(table).select('*'), table, filters);
      const order = parseOrder(sort);
      if (order) query = query.order(order.column, { ascending: order.ascending });
      if (limit) query = query.limit(limit);
      return unwrap(await query) || [];
    },

    async list(sort, limit) {
      let query = supabase.from(table).select('*');
      const order = parseOrder(sort);
      if (order) query = query.order(order.column, { ascending: order.ascending });
      if (limit) query = query.limit(limit);
      return unwrap(await query) || [];
    },

    async get(id) {
      return unwrap(await supabase.from(table).select('*').eq('id', id).single());
    },

    async create(values) {
      return unwrap(await supabase.from(table).insert(values).select().single());
    },

    async update(id, values) {
      return unwrap(await supabase.from(table).update(values).eq('id', id).select().single());
    },

    async delete(id) {
      unwrap(await supabase.from(table).delete().eq('id', id));
      return { id };
    },

    subscribe(callback) {
      return subscribeTable(table, callback);
    },
  };
}

const storyEntity = createEntity('stories');
const updateStory = storyEntity.update;
storyEntity.update = async (id, values) => {
  if (Object.keys(values).length === 1 && values.viewed_by) {
    unwrap(await supabase.rpc('mark_story_viewed', { story_id: id }));
    return storyEntity.get(id);
  }
  return updateStory(id, values);
};

// Messages page newest-first: `before` is an ISO timestamp cursor (exclusive),
// so older history is reachable however long the conversation gets.
const messageEntity = createEntity('messages');
/** @param {string} conversationId @param {{ before?: string, limit?: number }} [opts] */
messageEntity.page = async (conversationId, { before = undefined, limit = 100 } = {}) => {
  let query = supabase.from('messages').select('*')
    .eq('conversation_id', conversationId)
    .order('created_date', { ascending: false })
    .order('id', { ascending: false })
    .limit(limit);
  if (before) query = query.lt('created_date', before);
  return e2ee.decryptRows(unwrap(await query) || []);
};

// Every message read through the app is decrypted on this device first.
// Rows keep their server fields; `content`, `message_type` and `file` are
// replaced by the decrypted values and `e2ee_state` says what happened
// ('ok', 'plain' for old unencrypted rows, or why it could not be read).
const rawMessageFilter = messageEntity.filter;
messageEntity.filter = async (...args) => e2ee.decryptRows(await rawMessageFilter(...args));
const rawMessageGet = messageEntity.get;
messageEntity.get = async (id) => e2ee.decryptRow(await rawMessageGet(id));
messageEntity.list = async () => { throw new Error('Use page() for messages'); };
messageEntity.subscribe = (callback) => subscribeTable('messages', (event) => {
  if (event.type === 'delete') { callback(event); return; }
  e2ee.decryptRow(event.data).then((data) => callback({ ...event, data }));
});
// Plain inserts are refused by the server; use client.chat.send().
messageEntity.create = async () => { throw new Error('Messages must be sent with client.chat.send()'); };
messageEntity.update = async () => { throw new Error('Messages cannot be edited'); };

async function loadCurrentUser() {
  const { data: userData, error: userError } = await supabase.auth.getUser();
  if (userError || !userData?.user) {
    throw new Error('Not authenticated');
  }
  const authUser = userData.user;

  const { data: profile } = await supabase
    .from('profiles')
    .select('*')
    .eq('id', authUser.id)
    .maybeSingle();

  return {
    id: authUser.id,
    email: authUser.email,
    full_name: profile?.full_name || authUser.user_metadata?.full_name || authUser.email,
    display_name: profile?.display_name || null,
    profile_photo: profile?.profile_photo || null,
    bio: profile?.bio || null,
    profile_setup_done: profile?.profile_setup_done ?? false,
    deleted: profile?.deleted ?? false,
  };
}

const auth = {
  async me() {
    return loadCurrentUser();
  },

  async updateMe(patch) {
    const { data: userData, error: userError } = await supabase.auth.getUser();
    if (userError || !userData?.user) throw new Error('Not authenticated');
    const authUser = userData.user;

    const { app_password, ...profilePatch } = patch;

    if (Object.keys(profilePatch).length > 0) {
      unwrap(
        await supabase
          .from('profiles')
          .update(profilePatch)
          .eq('id', authUser.id)
      );
    }

    if (app_password !== undefined) {
      unwrap(await supabase.rpc('set_app_password', { password: app_password }));
    }

    return loadCurrentUser();
  },

  async signInWithPassword(email, password) {
    return unwrap(
      await supabase.auth.signInWithPassword({ email: email.trim().toLowerCase(), password })
    );
  },

  async signUp(email, password, fullName) {
    return unwrap(
      await supabase.auth.signUp({
        email: email.trim().toLowerCase(),
        password,
        options: { data: { full_name: fullName || '' }, emailRedirectTo: appUrl() },
      })
    );
  },

  // Sends the sign-up confirmation email again (Supabase rate-limits this).
  async resendConfirmation(email) {
    return unwrap(
      await supabase.auth.resend({
        type: 'signup',
        email: email.trim().toLowerCase(),
        options: { emailRedirectTo: appUrl() },
      })
    );
  },

  async verifyAppPassword(password) {
    return unwrap(await supabase.rpc('verify_app_password', { password }));
  },

  onAuthStateChange(callback) {
    const { data } = supabase.auth.onAuthStateChange((_event, session) => callback(session));
    return () => data.subscription.unsubscribe();
  },

  async logout(redirectTo) {
    // This device's private key is deleted and its public key revoked, so a
    // shared computer keeps nothing readable after sign-out.
    await e2ee.forgetThisDevice();
    await supabase.auth.signOut();
    sessionStorage.removeItem('chat_verified');
    if (redirectTo && typeof window !== 'undefined') window.location.href = redirectTo;
  },

  redirectToLogin() {
    if (typeof window !== 'undefined') window.location.href = '/';
  },
};

const integrations = {
  Core: {
    async UploadFile({ file }) {
      const { data: userData, error: userError } = await supabase.auth.getUser();
      if (userError || !userData?.user) throw new Error('Not authenticated');
      // Random object name: no original filename (privacy) and no guessable path.
      const ext = (MIME_EXTENSIONS[file.type] || 'bin');
      const path = `${userData.user.id}/${crypto.randomUUID()}.${ext}`;

      unwrap(
        await supabase.storage.from(STORAGE_BUCKET).upload(path, file, {
          cacheControl: '3600',
          upsert: false,
          contentType: file.type || undefined,
        })
      );

      // The bucket is private. Store the object path; it is turned into a
      // short-lived signed URL only when displayed (see src/lib/media.jsx).
      return { file_url: path };
    },
  },
};

const users = {
  // Exact-match lookup through a rate-limited RPC; the profiles table itself
  // is only readable for people you already share a conversation with.
  // Group admins only; checked again on the server.
  async addGroupMember(conversationId, email) {
    return unwrap(await supabase.rpc('add_group_member', { conv: conversationId, target: email }));
  },

  async removeGroupMember(conversationId, email) {
    return unwrap(await supabase.rpc('remove_group_member', { conv: conversationId, target: email }));
  },

  async leaveGroup(conversationId) {
    return unwrap(await supabase.rpc('leave_group', { conv: conversationId }));
  },

  async findByEmail(email) {
    const rows = unwrap(await supabase.rpc('find_profile_by_email', { target: email }));
    return rows?.[0] || null;
  },
};

// WhatsApp-style receipts and pins. Status is written only through these
// server functions, which check chat membership.
const chat = {
  /**
   * Encrypt on this device and send. Returns the stored row, decrypted.
   * @param {object} conversation  the chat row (id, is_group, participant_emails)
   * @param {{ kind: 'text'|'image'|'video'|'audio', text?: string, file?: object, duration?: number }} payload
   * @param {{ senderName?: string, replyToId?: string|null }} [opts]
   */
  async send(conversation, payload, { senderName, replyToId } = {}) {
    const { data: userData } = await supabase.auth.getUser();
    const me = userData?.user;
    if (!me) throw new Error('Not authenticated');
    const { id, e2ee: envelope, unreadableBy } = await e2ee.encryptForConversation(conversation, payload);
    const row = unwrap(await supabase.from('messages').insert({
      id,
      conversation_id: conversation.id,
      sender_email: me.email,
      sender_name: senderName || me.email,
      content: '',
      message_type: 'text',
      e2ee: envelope,
      file_url: payload.file?.path || null,
      ...(replyToId ? { reply_to_id: replyToId } : {}),
    }).select().single());
    // The chat list only ever shows a fixed label, never the text.
    await supabase.from('conversations').update({
      last_message: e2ee.ENCRYPTED_PREVIEW,
      last_message_time: new Date().toISOString(),
      last_sender_email: me.email,
    }).eq('id', conversation.id);
    return { message: await e2ee.decryptRow(row), unreadableBy };
  },
  // This device has received every message waiting for me (two grey ticks).
  async markDelivered() {
    return unwrap(await supabase.rpc('mark_messages_delivered'));
  },
  // I have this chat open on screen (blue ticks).
  async markRead(conversationId) {
    return unwrap(await supabase.rpc('mark_conversation_read', { conv: conversationId }));
  },
  // Returns the chat's pinned message ids, newest first (at most 3).
  async setPinned(conversationId, messageId, pinned) {
    return unwrap(await supabase.rpc('set_message_pinned', { conv: conversationId, msg: messageId, pinned }));
  },
};

// Where confirmation links land: this app's own address (e.g.
// https://sultansharifi.github.io/velochat/), never the project's default
// Site URL, which may still be localhost.
function appUrl() {
  if (typeof window === 'undefined') return undefined;
  return window.location.origin + import.meta.env.BASE_URL;
}

export const client = {
  auth,
  e2ee: {
    encryptAndUpload: e2ee.encryptAndUpload,
    safetyNumberWith: e2ee.safetyNumberWith,
    contactKeyStatus: e2ee.contactKeyStatus,
    sealCallDescription: e2ee.sealCallDescription,
    openCallDescription: e2ee.openCallDescription,
    callCode: e2ee.callCode,
  },
  users,
  chat,
  integrations,
  entities: {
    User: createEntity('profiles'),
    Conversation: createEntity('conversations'),
    Message: messageEntity,
    Story: storyEntity,
    Call: createEntity('calls'),
    CallSignal: createEntity('call_signals'),
  },
};
