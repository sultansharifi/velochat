import { useState } from 'react';
import { toast } from 'sonner';
import { X, Users, Camera, Loader2, Plus, Trash2 } from 'lucide-react';
import { base44 } from '@/api/base44Client';

export default function NewGroupDialog({ open, onClose, currentUser, onCreated }) {
  const [groupName, setGroupName] = useState('');
  const [groupPhoto, setGroupPhoto] = useState('');
  const [memberEmail, setMemberEmail] = useState('');
  const [members, setMembers] = useState([]);
  const [loading, setLoading] = useState(false);
  const [photoLoading, setPhotoLoading] = useState(false);

  if (!open) return null;

  const handlePhotoUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setPhotoLoading(true);
    try {
      const { file_url } = await base44.integrations.Core.UploadFile({ file });
      setGroupPhoto(file_url);
    } catch (err) {
      console.error('Failed to upload group photo:', err);
      toast.error('Failed to upload photo. Please try again.');
    } finally {
      setPhotoLoading(false);
    }
  };

  const addMember = () => {
    const email = memberEmail.trim().toLowerCase();
    if (!email || members.includes(email) || email === currentUser.email) return;
    setMembers(prev => [...prev, email]);
    setMemberEmail('');
  };

  const handleCreate = async () => {
    if (!groupName.trim()) return;
    setLoading(true);
    const allEmails = [currentUser.email, ...members];
    const allNames = [currentUser.full_name || currentUser.email, ...members];
    const inviteLink = `group-${Date.now()}-${Math.random().toString(36).slice(2)}`;
    try {
      const group = await base44.entities.Conversation.create({
        is_group: true,
        group_name: groupName.trim(),
        group_photo: groupPhoto || null,
        group_admin_email: currentUser.email,
        participant_emails: allEmails,
        participant_names: allNames,
        invite_link: inviteLink,
        last_message: 'Group created',
        last_message_time: new Date().toISOString(),
        last_sender_email: currentUser.email,
      });
      // Post a system message
      await base44.entities.Message.create({
        conversation_id: group.id,
        sender_email: currentUser.email,
        sender_name: currentUser.full_name || currentUser.email,
        content: `${currentUser.full_name || currentUser.email} created the group "${groupName.trim()}"`,
        message_type: 'text',
        read_by: [currentUser.email],
      });
      onCreated(group.id);
      onClose();
      setGroupName('');
      setGroupPhoto('');
      setMembers([]);
    } catch (err) {
      console.error('Failed to create group:', err);
      toast.error('Failed to create group. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/50 flex items-end sm:items-center justify-center p-0 sm:p-4">
      <div className="w-full sm:max-w-md bg-card rounded-t-2xl sm:rounded-2xl shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b border-border">
          <h2 className="text-base font-semibold text-foreground">New Group</h2>
          <button onClick={onClose} className="p-1.5 rounded-full hover:bg-secondary">
            <X className="w-5 h-5 text-muted-foreground" />
          </button>
        </div>

        <div className="p-4 space-y-4 max-h-[70vh] overflow-y-auto">
          {/* Group photo + name */}
          <div className="flex items-center gap-4">
            <label className="relative cursor-pointer flex-shrink-0">
              <div className="w-16 h-16 rounded-full bg-secondary flex items-center justify-center overflow-hidden">
                {photoLoading ? (
                  <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
                ) : groupPhoto ? (
                  <img src={groupPhoto} alt="Group" className="w-full h-full object-cover" />
                ) : (
                  <Camera className="w-6 h-6 text-muted-foreground" />
                )}
              </div>
              <input type="file" accept="image/*" className="hidden" onChange={handlePhotoUpload} />
              <div className="absolute bottom-0 right-0 w-5 h-5 rounded-full bg-primary flex items-center justify-center">
                <Plus className="w-3 h-3 text-white" />
              </div>
            </label>
            <input
              type="text"
              value={groupName}
              onChange={e => setGroupName(e.target.value)}
              placeholder="Group name"
              className="flex-1 bg-secondary rounded-xl px-4 py-2.5 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30"
            />
          </div>

          {/* Add members */}
          <div>
            <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide mb-2">Add Members</p>
            <div className="flex gap-2">
              <input
                type="email"
                value={memberEmail}
                onChange={e => setMemberEmail(e.target.value)}
                onKeyDown={e => e.key === 'Enter' && addMember()}
                placeholder="Enter email address"
                className="flex-1 bg-secondary rounded-xl px-4 py-2.5 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/30"
              />
              <button
                onClick={addMember}
                className="px-4 py-2.5 rounded-xl bg-primary text-primary-foreground text-sm font-medium hover:opacity-90"
              >
                Add
              </button>
            </div>

            {members.length > 0 && (
              <div className="mt-3 space-y-2">
                {members.map(email => (
                  <div key={email} className="flex items-center justify-between px-3 py-2 rounded-xl bg-secondary/50">
                    <span className="text-sm text-foreground">{email}</span>
                    <button onClick={() => setMembers(prev => prev.filter(m => m !== email))}>
                      <Trash2 className="w-4 h-4 text-muted-foreground hover:text-destructive" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Invite link info */}
          <p className="text-xs text-muted-foreground">
            Members will be added to the group. You can also share the invite link after creation.
          </p>
        </div>

        <div className="px-4 py-3 border-t border-border">
          <button
            onClick={handleCreate}
            disabled={!groupName.trim() || loading}
            className="w-full py-2.5 rounded-xl bg-primary text-primary-foreground font-semibold text-sm hover:opacity-90 disabled:opacity-50 flex items-center justify-center gap-2"
          >
            {loading && <Loader2 className="w-4 h-4 animate-spin" />}
            Create Group
          </button>
        </div>
      </div>
    </div>
  );
}