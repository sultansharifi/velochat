import { Lock } from 'lucide-react';
import { format, isToday, isYesterday } from 'date-fns';
import { MediaImg } from '@/lib/media';

function formatTime(dateStr) {
  if (!dateStr) return '';
  const date = new Date(dateStr);
  if (isToday(date)) return format(date, 'HH:mm');
  if (isYesterday(date)) return 'Yesterday';
  return format(date, 'dd/MM/yy');
}

function getInitials(name) {
  return name?.split(' ').map(n => n[0]).join('').toUpperCase().slice(0, 2) || '?';
}

const avatarColors = [
  'bg-red-400', 'bg-blue-400', 'bg-green-400', 'bg-purple-400',
  'bg-orange-400', 'bg-pink-400', 'bg-teal-400', 'bg-cyan-400'
];

function getAvatarColor(name) {
  let hash = 0;
  for (let i = 0; i < (name?.length || 0); i++) {
    hash = name.charCodeAt(i) + ((hash << 5) - hash);
  }
  return avatarColors[Math.abs(hash) % avatarColors.length];
}

export default function ContactItem({ conversation, isActive, onClick, currentUserEmail }) {
  const isGroup = conversation.is_group;
  const otherName = isGroup
    ? (conversation.group_name || 'Group')
    : (conversation.participant_names?.find((_, i) =>
        conversation.participant_emails?.[i] !== currentUserEmail
      ) || conversation.participant_names?.[0] || 'Unknown');

  const isLastFromMe = conversation.last_sender_email === currentUserEmail;
  const hasUnread = conversation.unread_count > 0;

  return (
    <button
      onClick={onClick}
      className={`w-full flex items-center gap-3 px-4 py-3 transition-colors hover:bg-secondary/60 ${
        isActive ? 'bg-primary/10 border-l-2 border-primary' : ''
      }`}
    >
      <div className="relative flex-shrink-0">
        {isGroup && conversation.group_photo ? (
          <MediaImg value={conversation.group_photo} alt={otherName} className="w-12 h-12 rounded-full object-cover" />
        ) : (
          <div className={`w-12 h-12 rounded-full flex items-center justify-center text-white font-semibold text-sm ${getAvatarColor(otherName)}`}>
            {getInitials(otherName)}
          </div>
        )}
      </div>
      <div className="flex-1 min-w-0 text-left">
        <div className="flex items-center justify-between">
          <span className={`text-sm truncate ${hasUnread ? 'font-bold text-foreground' : 'font-semibold text-foreground'}`}>{otherName}</span>
          <span className={`text-xs flex-shrink-0 ml-2 ${hasUnread ? 'text-primary font-semibold' : 'text-muted-foreground'}`}>
            {formatTime(conversation.last_message_time)}
          </span>
        </div>
        <div className="flex items-center justify-between mt-0.5">
          <p className={`text-sm truncate ${hasUnread ? 'text-foreground font-medium' : 'text-muted-foreground'}`}>
            {isLastFromMe && <span className="text-primary text-xs">You: </span>}
            {conversation.last_message === 'Encrypted message' && <Lock className="inline w-3 h-3 mr-1 -mt-0.5" />}
            {conversation.last_message || 'No messages yet'}
          </p>
          {hasUnread && (
            <span className="bg-primary text-primary-foreground text-xs font-bold rounded-full min-w-[20px] h-5 flex items-center justify-center px-1.5 flex-shrink-0 ml-2">
              {conversation.unread_count}
            </span>
          )}
        </div>
      </div>
    </button>
  );
}