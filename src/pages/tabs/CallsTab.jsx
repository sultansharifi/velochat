import { useState, useEffect } from 'react';
import { toast } from 'sonner';
import { Phone, Video, PhoneIncoming, PhoneOutgoing, PhoneMissed, Plus } from 'lucide-react';
import { base44 } from '@/api/base44Client';

const avatarColors = ['bg-red-400','bg-blue-400','bg-green-400','bg-purple-400','bg-orange-400','bg-pink-400','bg-teal-400','bg-cyan-400'];
function getColor(name) {
  let h = 0;
  for (let i = 0; i < (name?.length || 0); i++) h = name.charCodeAt(i) + ((h << 5) - h);
  return avatarColors[Math.abs(h) % avatarColors.length];
}
function getInitials(name) {
  return name?.split(' ').map(n => n[0]).join('').toUpperCase().slice(0, 2) || '?';
}
function formatDuration(secs) {
  if (!secs) return '';
  const m = Math.floor(secs / 60), s = secs % 60;
  return `${m}:${String(s).padStart(2, '0')}`;
}
function formatDate(dateStr) {
  const d = new Date(dateStr);
  return d.toLocaleDateString([], { month: '2-digit', day: '2-digit' });
}

export default function CallsTab({ currentUser }) {
  const [calls, setCalls] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    base44.entities.Call.filter({}, '-created_date', 30)
      .then(all => setCalls(all.filter(c => c.caller_email === currentUser?.email || c.callee_email === currentUser?.email)))
      .catch((err) => {
        console.error('Failed to load call history:', err);
        toast.error('Could not load call history.');
      })
      .finally(() => setLoading(false));
  }, [currentUser]);

  const getCallInfo = (call) => {
    const isOutgoing = call.caller_email === currentUser?.email;
    const otherName = isOutgoing ? call.callee_name : call.caller_name;
    return { isOutgoing, otherName };
  };

  return (
    <div className="h-full flex flex-col bg-background" style={{ paddingTop: 'env(safe-area-inset-top)' }}>
      <div className="px-4 py-3 bg-card border-b border-border flex items-center justify-between flex-shrink-0">
        <h1 className="text-xl font-bold text-foreground">Calls</h1>
        <button className="w-8 h-8 rounded-full bg-primary/10 flex items-center justify-center">
          <Plus className="w-4 h-4 text-primary" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto">
        {loading ? (
          <div className="flex justify-center py-12">
            <div className="w-6 h-6 border-2 border-primary border-t-transparent rounded-full animate-spin" />
          </div>
        ) : calls.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-center px-6">
            <div className="w-16 h-16 rounded-full bg-secondary flex items-center justify-center mb-3">
              <Phone className="w-8 h-8 text-muted-foreground" />
            </div>
            <p className="text-muted-foreground text-sm font-medium">No recent calls</p>
            <p className="text-muted-foreground text-xs mt-1">Your call history will appear here</p>
          </div>
        ) : (
          <div>
            <p className="px-4 py-2 text-xs font-semibold text-muted-foreground uppercase tracking-wide">Recent</p>
            {calls.map(call => {
              const { isOutgoing, otherName } = getCallInfo(call);
              const isMissed = call.status === 'missed';
              const CallIcon = isMissed ? PhoneMissed : isOutgoing ? PhoneOutgoing : PhoneIncoming;
              return (
                <div key={call.id} className="flex items-center gap-3 px-4 py-3 hover:bg-secondary/40 transition-colors">
                  <div className={`w-11 h-11 rounded-full flex items-center justify-center text-white font-semibold text-sm flex-shrink-0 ${getColor(otherName)}`}>
                    {getInitials(otherName)}
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className={`text-sm font-semibold truncate ${isMissed ? 'text-red-500' : 'text-foreground'}`}>
                      {otherName || 'Unknown'}
                    </p>
                    <div className="flex items-center gap-1.5">
                      <CallIcon className={`w-3 h-3 ${isMissed ? 'text-red-400' : 'text-muted-foreground'}`} />
                      <span className="text-xs text-muted-foreground">
                        {call.call_type === 'video' ? 'Video' : 'Voice'} · {formatDate(call.created_date)}
                        {call.duration_seconds > 0 && ` · ${formatDuration(call.duration_seconds)}`}
                      </span>
                    </div>
                  </div>
                  <button className="p-2 rounded-full hover:bg-secondary">
                    {call.call_type === 'video'
                      ? <Video className="w-4 h-4 text-primary" />
                      : <Phone className="w-4 h-4 text-primary" />}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}