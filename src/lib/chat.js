import { base44 } from '@/api/base44Client';

// Best available human-readable name for a user.
export function getUserDisplayName(user) {
  return user?.display_name || user?.full_name || user?.email || '';
}

// Resolve the name to show for a conversation from the current user's perspective.
// Groups use their group name; direct chats use the other participant's name.
export function getConversationName(conversation, currentUserEmail) {
  if (!conversation) return 'Unknown';
  if (conversation.is_group) return conversation.group_name || 'Group';
  const names = conversation.participant_names;
  const emails = conversation.participant_emails;
  return (
    names?.find((_, i) => emails?.[i] !== currentUserEmail) ||
    names?.[0] ||
    'Unknown'
  );
}

// Upload a file through the Base44 Core integration and return its URL.
export async function uploadFile(file) {
  const { file_url } = await base44.integrations.Core.UploadFile({ file });
  return file_url;
}

// Load a user's conversations, most recently active first.
export function fetchUserConversations(email, limit = 50) {
  return base44.entities.Conversation.filter(
    { participant_emails: email },
    '-last_message_time',
    limit,
  );
}

// Update a conversation's last-message preview after a message is sent.
export function updateConversationPreview(conversationId, content, senderEmail) {
  return base44.entities.Conversation.update(conversationId, {
    last_message: content,
    last_message_time: new Date().toISOString(),
    last_sender_email: senderEmail,
  });
}
