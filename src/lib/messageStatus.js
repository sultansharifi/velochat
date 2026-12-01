// WhatsApp-style delivery status for a message the current user sent.
//
//   'pending'   clock      not yet stored on the server
//   'sent'      ✓ grey     stored on the server
//   'delivered' ✓✓ grey    reached every recipient's device
//   'read'      ✓✓ blue    every recipient opened the chat
//
// In a group, "every recipient" means every member other than the sender.

const lower = (e) => String(e || '').trim().toLowerCase();

export function messageStatus(message, participantEmails) {
  if (!message || (typeof message.id === 'string' && message.id.startsWith('temp-'))) {
    return 'pending';
  }
  const sender = lower(message.sender_email);
  const recipients = [...new Set((participantEmails || []).map(lower))].filter(
    (e) => e && e !== sender
  );
  if (recipients.length === 0) return 'sent';
  const read = new Set((message.read_by || []).map(lower));
  const delivered = new Set((message.delivered_to || []).map(lower));
  if (recipients.every((e) => read.has(e))) return 'read';
  if (recipients.every((e) => delivered.has(e) || read.has(e))) return 'delivered';
  return 'sent';
}

// Short one-line preview of a message, used in reply quotes and the pin bar.
export function messagePreview(message) {
  if (!message) return '';
  const text = String(message.content || '').replace(/\s+/g, ' ').trim();
  if (text) return text.length > 120 ? `${text.slice(0, 117)}…` : text;
  switch (message.message_type) {
    case 'image': return '🖼 Photo';
    case 'video': return '🎥 Video';
    case 'audio': return '🎤 Voice message';
    default: return '';
  }
}
