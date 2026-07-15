import { useState } from 'react';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { base44 } from '@/api/base44Client';
import { UserPlus, Loader2, CheckCircle } from 'lucide-react';

export default function NewChatDialog({ open, onClose, currentUser, onCreated }) {
  const [email, setEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const normalizeEmail = (e) => e.trim().toLowerCase();

  const handleCreate = async () => {
    const targetEmail = normalizeEmail(email);
    if (!targetEmail || !targetEmail.includes('@')) {
      setError('Please enter a valid email address.');
      return;
    }
    if (targetEmail === normalizeEmail(currentUser.email)) {
      setError("You can't start a chat with yourself.");
      return;
    }

    setLoading(true);
    setError('');

    try {
      // Check if conversation already exists
      const existing = await base44.entities.Conversation.filter({ participant_emails: currentUser.email });
      const found = existing.find(c =>
        !c.is_group && c.participant_emails?.map(e => e.toLowerCase()).includes(targetEmail)
      );
      if (found) {
        onCreated(found.id);
        reset();
        return;
      }

      // Look up user by email (best-effort — fall back to the email as the name)
      let targetName = targetEmail;
      try {
        const users = await base44.entities.User.filter({ email: targetEmail });
        if (users.length > 0) {
          targetName = users[0].display_name || users[0].full_name || targetEmail;
        }
      } catch (lookupErr) {
        console.warn('User lookup failed, using email as name:', lookupErr);
      }

      const conv = await base44.entities.Conversation.create({
        participant_emails: [currentUser.email, targetEmail],
        participant_names: [currentUser.display_name || currentUser.full_name || currentUser.email, targetName],
        last_message: '',
        last_message_time: new Date().toISOString(),
        unread_count: 0,
      });

      onCreated(conv.id);
      reset();
    } catch (err) {
      console.error('Failed to start conversation:', err);
      setError('Could not start the conversation. Please try again.');
      setLoading(false);
    }
  };

  const reset = () => {
    setEmail('');
    setError('');
    setLoading(false);
    onClose();
  };

  return (
    <Dialog open={open} onOpenChange={reset}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <UserPlus className="w-5 h-5 text-primary" />
            New Conversation
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-4 pt-2">
          <div>
            <label className="text-sm font-medium text-foreground mb-1 block">Email Address</label>
            <Input
              placeholder="contact@example.com"
              type="email"
              value={email}
              onChange={e => { setEmail(e.target.value); setError(''); }}
              onKeyDown={e => e.key === 'Enter' && handleCreate()}
            />
          </div>
          {error && <p className="text-sm text-destructive bg-destructive/10 rounded-lg px-3 py-2">{error}</p>}
          <Button
            onClick={handleCreate}
            disabled={!email.trim() || loading}
            className="w-full bg-primary hover:bg-primary/90"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin mr-2" /> : null}
            Start Chat
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}