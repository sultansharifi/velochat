import { createClient } from '@supabase/supabase-js';

const url = process.env.SUPABASE_URL;
const anonKey = process.env.SUPABASE_ANON_KEY;
const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!url || !anonKey || !serviceRoleKey) {
  throw new Error('Set SUPABASE_URL, SUPABASE_ANON_KEY, and SUPABASE_SERVICE_ROLE_KEY.');
}

const admin = createClient(url, serviceRoleKey, { auth: { persistSession: false } });
const stamp = Date.now();
const password = `Velochat-${stamp}!`;
const users = [1, 2, 3].map(index => ({
  email: `smoke-${stamp}-${index}@example.com`,
  name: `Smoke User ${index}`,
}));
const userIds = [];
let conversationId;
let messageId;
let storyId;
let signalId;
let uploadPath;

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function unwrap(result) {
  if (result.error) throw result.error;
  return result.data;
}

async function createTestUser(user) {
  const data = unwrap(await admin.auth.admin.createUser({
    email: user.email,
    password,
    email_confirm: true,
    user_metadata: { full_name: user.name },
  }));
  userIds.push(data.user.id);

  const client = createClient(url, anonKey, { auth: { persistSession: false } });
  unwrap(await client.auth.signInWithPassword({ email: user.email, password }));
  return { ...user, id: data.user.id, client };
}

try {
  const [first, second, outsider] = await Promise.all(users.map(createTestUser));

  unwrap(await first.client.from('profiles').update({
    display_name: first.name,
    profile_setup_done: true,
  }).eq('id', first.id));

  unwrap(await first.client.rpc('set_app_password', { password: '2468' }));
  assert(unwrap(await first.client.rpc('verify_app_password', { password: '2468' })) === true, 'PIN verification failed.');
  assert(unwrap(await first.client.rpc('verify_app_password', { password: '0000' })) === false, 'Invalid PIN was accepted.');

  const conversation = unwrap(await first.client.from('conversations').insert({
    participant_emails: [first.email, second.email],
    participant_names: [first.name, second.name],
  }).select().single());
  conversationId = conversation.id;

  const message = unwrap(await first.client.from('messages').insert({
    conversation_id: conversationId,
    sender_email: first.email,
    sender_name: first.name,
    content: '',
    e2ee: '{"v":1,"smoke":true}',
    read_by: [first.email],
  }).select().single());
  messageId = message.id;

  // Since the V1 E2EE migration the server refuses readable messages.
  const plain = await first.client.from('messages').insert({
    conversation_id: conversationId,
    sender_email: first.email,
    content: 'Smoke test plaintext',
  });
  assert(plain.error, 'Server accepted a plaintext message.');

  const secondMessages = unwrap(await second.client.from('messages').select('*').eq('conversation_id', conversationId));
  assert(secondMessages.length === 1 && secondMessages[0].id === messageId, 'Participant could not read the message.');

  const outsiderConversations = unwrap(await outsider.client.from('conversations').select('*').eq('id', conversationId));
  assert(outsiderConversations.length === 0, 'RLS exposed a conversation to a non-participant.');

  const story = unwrap(await first.client.from('stories').insert({
    user_email: first.email,
    user_name: first.name,
    file_url: 'https://example.com/story.png',
    media_type: 'image',
    viewed_by: [first.email],
  }).select().single());
  storyId = story.id;
  unwrap(await second.client.rpc('mark_story_viewed', { story_id: storyId }));
  const viewedStory = unwrap(await second.client.from('stories').select('*').eq('id', storyId).single());
  assert(viewedStory.viewed_by.includes(second.email), 'Story view was not recorded.');

  uploadPath = `${first.id}/smoke-${stamp}.png`;
  unwrap(await first.client.storage.from('uploads').upload(
    uploadPath,
    new Blob([new Uint8Array([137, 80, 78, 71])], { type: 'image/png' }),
    { contentType: 'image/png' }
  ));
  const publicUrl = first.client.storage.from('uploads').getPublicUrl(uploadPath).data.publicUrl;
  assert((await fetch(publicUrl)).ok, 'Uploaded media is not publicly readable.');

  const signal = unwrap(await first.client.from('call_signals').insert({
    caller_email: first.email,
    callee_email: second.email,
    caller_name: first.name,
    callee_name: second.name,
    call_type: 'voice',
    status: 'pending',
  }).select().single());
  signalId = signal.id;
  unwrap(await second.client.from('call_signals').update({ status: 'active' }).eq('id', signalId));
  unwrap(await second.client.from('call_signals').update({ status: 'ended' }).eq('id', signalId));
  const calls = unwrap(await first.client.from('calls').select('*').eq('signal_id', signalId));
  assert(calls.length === 1 && calls[0].status === 'completed', 'Call history was not recorded.');

  console.log('Supabase smoke test passed.');
} finally {
  if (uploadPath) await admin.storage.from('uploads').remove([uploadPath]);
  if (signalId) await admin.from('call_signals').delete().eq('id', signalId);
  if (storyId) await admin.from('stories').delete().eq('id', storyId);
  if (messageId) await admin.from('messages').delete().eq('id', messageId);
  if (conversationId) await admin.from('conversations').delete().eq('id', conversationId);
  await Promise.all(userIds.map(id => admin.auth.admin.deleteUser(id)));
}
