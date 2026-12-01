import { useState } from 'react';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { client } from '@/api/client';
import { Users, UserMinus, LogOut, Loader2, Crown } from 'lucide-react';

// Everyone in the group sees who is in it. The admin can remove someone;
// anyone can leave. The server checks who may do what; this dialog only
// asks for a second tap before anything happens.
export default function GroupMembersDialog({ open, onClose, conversation, currentUserEmail, onChanged, onLeft }) {
  const [removed, setRemoved] = useState([]);
  const [confirm, setConfirm] = useState(null); // email to remove, or 'leave'
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState('');

  const me = (currentUserEmail || '').toLowerCase();
  const admin = (conversation?.group_admin_email || '').toLowerCase();
  const isAdmin = !!me && me === admin;
  const emails = conversation?.participant_emails || [];
  const names = conversation?.participant_names || [];
  const members = emails
    .map((email, i) => ({ email: email.toLowerCase(), name: names[i] || email }))
    .filter(m => !removed.includes(m.email))
    .sort((a, b) => Number(b.email === admin) - Number(a.email === admin));

  const close = () => {
    setConfirm(null);
    setError('');
    onClose();
  };

  const remove = async (email) => {
    if (confirm !== email) { setConfirm(email); return; }
    setBusy(email);
    setError('');
    try {
      await client.users.removeGroupMember(conversation.id, email);
      setRemoved(r => [...r, email]);
      onChanged?.();
    } catch (err) {
      setError(err?.message || 'Could not remove this member.');
    }
    setBusy(null);
    setConfirm(null);
  };

  const leave = async () => {
    if (confirm !== 'leave') { setConfirm('leave'); return; }
    setBusy('leave');
    setError('');
    try {
      await client.users.leaveGroup(conversation.id);
      close();
      onLeft?.();
    } catch (err) {
      setError(err?.message || 'Could not leave the group.');
      setBusy(null);
      setConfirm(null);
    }
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Users className="w-5 h-5 text-primary" />
            Members ({members.length})
          </DialogTitle>
        </DialogHeader>
        <ul className="max-h-80 overflow-y-auto divide-y divide-border -mx-2">
          {members.map(m => (
            <li key={m.email} className="flex items-center gap-3 px-2 py-2">
              <div className="flex-1 min-w-0">
                <p className="text-sm font-medium text-foreground truncate flex items-center gap-1">
                  {m.name}{m.email === me ? ' (you)' : ''}
                  {m.email === admin && <Crown className="w-3.5 h-3.5 text-amber-500 flex-shrink-0" aria-label="Admin" />}
                </p>
                <p className="text-xs text-muted-foreground truncate">{m.email}</p>
              </div>
              {m.email === admin && <span className="text-xs text-amber-600 font-medium">Admin</span>}
              {isAdmin && m.email !== me && (
                <button
                  onClick={() => remove(m.email)}
                  disabled={!!busy}
                  aria-label={`Remove ${m.name}`}
                  className={`flex items-center gap-1 px-2 py-1 rounded-md text-xs ${confirm === m.email ? 'bg-destructive text-destructive-foreground' : 'text-destructive hover:bg-destructive/10'}`}
                >
                  {busy === m.email ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <UserMinus className="w-3.5 h-3.5" />}
                  {confirm === m.email ? 'Tap to confirm' : 'Remove'}
                </button>
              )}
            </li>
          ))}
        </ul>
        {error && <p className="text-sm text-destructive bg-destructive/10 rounded-lg px-3 py-2">{error}</p>}
        <Button
          variant="outline"
          onClick={leave}
          disabled={!!busy}
          className={`w-full ${confirm === 'leave' ? 'bg-destructive text-destructive-foreground hover:bg-destructive/90' : 'text-destructive'}`}
        >
          {busy === 'leave' ? <Loader2 className="w-4 h-4 animate-spin mr-2" /> : <LogOut className="w-4 h-4 mr-2" />}
          {confirm === 'leave'
            ? (isAdmin && members.length > 1 ? 'Tap again: leave (admin passes to the next member)' : 'Tap again to leave')
            : 'Leave group'}
        </Button>
      </DialogContent>
    </Dialog>
  );
}
