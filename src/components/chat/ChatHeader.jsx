import { ArrowLeft, Phone, MoreVertical, Search, Video } from 'lucide-react';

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

export default function ChatHeader({ conversation, currentUserEmail, onBack, onVoiceCall, onVideoCall }) {
  const otherName = conversation?.participant_names?.find((_, i) => 
    conversation.participant_emails?.[i] !== currentUserEmail
  ) || conversation?.participant_names?.[0] || 'Unknown';

  return (
    <div className="h-14 px-3 flex items-center gap-3 bg-card border-b border-border flex-shrink-0">
      <button
        onClick={onBack}
        className="p-1.5 rounded-lg hover:bg-secondary transition-colors md:hidden"
      >
        <ArrowLeft className="w-5 h-5 text-foreground" />
      </button>

      <div className={`w-10 h-10 rounded-full flex-shrink-0 flex items-center justify-center text-white font-semibold text-sm ${getAvatarColor(otherName)}`}>
        {getInitials(otherName)}
      </div>

      <div className="flex-1 min-w-0">
        <h2 className="font-semibold text-sm text-foreground truncate">{otherName}</h2>
        <p className="text-xs text-muted-foreground">last seen recently</p>
      </div>

      <div className="flex items-center gap-1">
        <button className="p-2 rounded-lg hover:bg-secondary transition-colors">
          <Search className="w-5 h-5 text-muted-foreground" />
        </button>
        <button onClick={onVoiceCall} className="p-2 rounded-lg hover:bg-secondary transition-colors">
          <Phone className="w-5 h-5 text-muted-foreground" />
        </button>
        <button onClick={onVideoCall} className="p-2 rounded-lg hover:bg-secondary transition-colors">
          <Video className="w-5 h-5 text-muted-foreground" />
        </button>
        <button className="p-2 rounded-lg hover:bg-secondary transition-colors">
          <MoreVertical className="w-5 h-5 text-muted-foreground" />
        </button>
      </div>
    </div>
  );
}