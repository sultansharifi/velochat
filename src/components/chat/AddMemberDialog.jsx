import { useState } from 'react';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { client } from '@/api/client';
import { UserPlus, Loader2 } from 'lucide-react';

// Group admin adds someone by email. The server checks the admin, the
// account and the size limit; this dialog only collects the address.
export default function AddMemberDialog({ open, onClose, conversation, onAdded }) {
  const [email, setEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const reset = () => {
    setEmail('');
    setError('');
    setLoading(false);
    onClose();
  };

  const handleAdd = async () => {
    const target = email.trim().toLowerCase();
    if (!target.includes('@')) {
      setError('Please enter a valid email address.');
      return;
    }
    if (conversation?.participant_emails?.some(e => e.toLowerCase() === target)) {
      setError('Already a member of this group.');
      return;
    }
    setLoading(true);
    setError('');
    try {
      await client.users.addGroupMember(conversation.id, target);
      onAdded?.();
      reset();
    } catch (err) {
      setError(err?.message || 'Could not add this person. Please try again.');
      setLoading(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={reset}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <UserPlus className="w-5 h-5 text-primary" />
            Add member
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-4 pt-2">
          <div>
            <label className="text-sm font-medium text-foreground mb-1 block">Email Address</label>
            <Input
              placeholder="friend@example.com"
              type="email"
              value={email}
              onChange={e => { setEmail(e.target.value); setError(''); }}
              onKeyDown={e => e.key === 'Enter' && handleAdd()}
            />
          </div>
          {error && <p className="text-sm text-destructive bg-destructive/10 rounded-lg px-3 py-2">{error}</p>}
          <Button
            onClick={handleAdd}
            disabled={!email.trim() || loading}
            className="w-full bg-primary hover:bg-primary/90"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin mr-2" /> : null}
            Add to group
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
