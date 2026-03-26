import { useState } from 'react';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { base44 } from '@/api/base44Client';
import { UserPlus, Loader2 } from 'lucide-react';

export default function NewChatDialog({ open, onClose, currentUser, onCreated }) {
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [loading, setLoading] = useState(false);

  const handleCreate = async () => {
    if (!email.trim() || !name.trim()) return;
    setLoading(true);

    // Check if conversation already exists
    const existing = await base44.entities.Conversation.filter({
      participant_emails: currentUser.email
    });
    
    const found = existing.find(c => c.participant_emails?.includes(email.trim()));
    if (found) {
      onCreated(found.id);
      setEmail('');
      setName('');
      setLoading(false);
      onClose();
      return;
    }

    const conv = await base44.entities.Conversation.create({
      participant_emails: [currentUser.email, email.trim()],
      participant_names: [currentUser.full_name || currentUser.email, name.trim()],
      last_message: '',
      last_message_time: new Date().toISOString(),
      unread_count: 0,
    });
    
    onCreated(conv.id);
    setEmail('');
    setName('');
    setLoading(false);
    onClose();
  };

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <UserPlus className="w-5 h-5 text-primary" />
            New Conversation
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-4 pt-2">
          <div>
            <label className="text-sm font-medium text-foreground mb-1 block">Contact Name</label>
            <Input
              placeholder="John Doe"
              value={name}
              onChange={e => setName(e.target.value)}
            />
          </div>
          <div>
            <label className="text-sm font-medium text-foreground mb-1 block">Contact Email</label>
            <Input
              placeholder="john@example.com"
              type="email"
              value={email}
              onChange={e => setEmail(e.target.value)}
            />
          </div>
          <Button
            onClick={handleCreate}
            disabled={!email.trim() || !name.trim() || loading}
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