import { supabase } from '@/lib/supabase';

const STORAGE_BUCKET = 'uploads';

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
        options: { data: { full_name: fullName || '' } },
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
      const { data: userData } = await supabase.auth.getUser();
      const userId = userData?.user?.id || 'anonymous';
      const safeName = file.name ? file.name.replace(/[^\w.\-]/g, '_') : 'file';
      const path = `${userId}/${Date.now()}-${safeName}`;

      unwrap(
        await supabase.storage.from(STORAGE_BUCKET).upload(path, file, {
          cacheControl: '3600',
          upsert: false,
          contentType: file.type || undefined,
        })
      );

      const { data } = supabase.storage.from(STORAGE_BUCKET).getPublicUrl(path);
      return { file_url: data.publicUrl };
    },
  },
};

export const client = {
  auth,
  integrations,
  entities: {
    User: createEntity('profiles'),
    Conversation: createEntity('conversations'),
    Message: createEntity('messages'),
    Story: storyEntity,
    Call: createEntity('calls'),
    CallSignal: createEntity('call_signals'),
  },
};
