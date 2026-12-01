import { ArrowLeft, Phone, MoreVertical, Search, Video, UserPlus } from 'lucide-react';
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { MediaImg } from '@/lib/media';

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

function getInitials(name) {
  return name?.split(' ').map(n => n[0]).join('').toUpperCase().slice(0, 2) || '?';
}

export default function ChatHeader({ conversation, currentUserEmail, onBack, onVoiceCall, onVideoCall, onAddMember }) {
  const isGroup = conversation?.is_group;
  const otherName = isGroup
    ? (conversation.group_name || 'Group')
    : (conversation?.participant_names?.find((_, i) =>
        conversation.participant_emails?.[i] !== currentUserEmail
      ) || conversation?.participant_names?.[0] || 'Unknown');
  const memberCount = isGroup ? conversation?.participant_emails?.length : null;
  const isAdmin = isGroup && !!currentUserEmail &&
    conversation?.group_admin_email?.toLowerCase() === currentUserEmail.toLowerCase();

  return (
    <div className="h-14 px-2 flex items-center gap-2 bg-card border-b border-border flex-shrink-0">
      <button
        onClick={onBack}
        aria-label="Go back"
        className="p-2 rounded-full hover:bg-secondary transition-colors md:hidden flex-shrink-0"
      >
        <ArrowLeft className="w-5 h-5 text-foreground" />
      </button>

      <div className="relative flex-shrink-0">
        {isGroup && conversation?.group_photo ? (
          <MediaImg value={conversation.group_photo} alt={otherName} className="w-10 h-10 rounded-full object-cover" />
        ) : (
          <div className={`w-10 h-10 rounded-full flex items-center justify-center text-white font-semibold text-sm ${getAvatarColor(otherName)}`}>
            {getInitials(otherName)}
          </div>
        )}
        {!isGroup && <span className="absolute bottom-0 right-0 w-2.5 h-2.5 rounded-full bg-telegram-green border-2 border-card" />}
      </div>

      <div className="flex-1 min-w-0">
        <h2 className="font-semibold text-sm text-foreground truncate leading-tight">{otherName}</h2>
        {isGroup
          ? <p className="text-xs text-muted-foreground">{memberCount} members</p>
          : <p className="text-xs text-telegram-green font-medium">online</p>
        }
      </div>

      <div className="flex items-center">
        <button aria-label="Search in conversation" className="p-2 rounded-full hover:bg-secondary transition-colors">
          <Search className="w-5 h-5 text-muted-foreground" />
        </button>
        <button onClick={onVoiceCall} aria-label="Voice call" className="p-2 rounded-full hover:bg-secondary transition-colors">
          <Phone className="w-5 h-5 text-muted-foreground" />
        </button>
        <button onClick={onVideoCall} aria-label="Video call" className="p-2 rounded-full hover:bg-secondary transition-colors">
          <Video className="w-5 h-5 text-muted-foreground" />
        </button>
        {isAdmin && onAddMember ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button aria-label="More options" className="p-2 rounded-full hover:bg-secondary transition-colors">
                <MoreVertical className="w-5 h-5 text-muted-foreground" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={onAddMember}>
                <UserPlus className="w-4 h-4 mr-2" />
                Add member
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        ) : (
          <button aria-label="More options" className="p-2 rounded-full hover:bg-secondary transition-colors">
            <MoreVertical className="w-5 h-5 text-muted-foreground" />
          </button>
        )}
      </div>
    </div>
  );
}