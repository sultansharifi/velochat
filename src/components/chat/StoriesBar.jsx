import { useState, useEffect, useRef } from 'react';
import { toast } from 'sonner';
import { X, Plus, ChevronLeft, ChevronRight } from 'lucide-react';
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

// ─── Full-screen Story Viewer ─────────────────────────────────────────────────
function StoryViewer({ groups, startGroupIndex, currentUser, onClose }) {
  const [groupIdx, setGroupIdx] = useState(startGroupIndex);
  const [storyIdx, setStoryIdx] = useState(0);
  const [progress, setProgress] = useState(0);
  const timerRef = useRef(null);
  const DURATION = 5000;

  const group = groups[groupIdx];
  const story = group?.stories[storyIdx];

  useEffect(() => {
    setProgress(0);
    const start = Date.now();
    timerRef.current = setInterval(() => {
      const elapsed = Date.now() - start;
      const pct = Math.min((elapsed / DURATION) * 100, 100);
      setProgress(pct);
      if (pct >= 100) goNext();
    }, 50);
    // Mark as viewed
    if (story && currentUser?.email && !story.viewed_by?.includes(currentUser.email)) {
      base44.entities.Story.update(story.id, {
        viewed_by: [...(story.viewed_by || []), currentUser.email]
      }).catch((err) => {
        // Marking a story as viewed is best-effort; log but don't disrupt playback
        console.warn('Failed to mark story as viewed:', err);
      });
    }
    return () => clearInterval(timerRef.current);
  }, [groupIdx, storyIdx]);

  const goNext = () => {
    clearInterval(timerRef.current);
    if (storyIdx < group.stories.length - 1) {
      setStoryIdx(i => i + 1);
    } else if (groupIdx < groups.length - 1) {
      setGroupIdx(i => i + 1);
      setStoryIdx(0);
    } else {
      onClose();
    }
  };

  const goPrev = () => {
    clearInterval(timerRef.current);
    if (storyIdx > 0) {
      setStoryIdx(i => i - 1);
    } else if (groupIdx > 0) {
      setGroupIdx(i => i - 1);
      setStoryIdx(0);
    }
  };

  if (!story) return null;
  const isVideo = story.media_type === 'video' || story.file_url?.match(/\.(mp4|webm|mov)$/i);

  return (
    <div className="fixed inset-0 z-50 bg-black flex flex-col">
      {/* Progress bars */}
      <div className="absolute top-0 left-0 right-0 z-10 flex gap-1 p-2 pt-safe">
        {group.stories.map((_, i) => (
          <div key={i} className="flex-1 h-0.5 bg-white/30 rounded-full overflow-hidden">
            <div
              className="h-full bg-white rounded-full transition-none"
              style={{ width: i < storyIdx ? '100%' : i === storyIdx ? `${progress}%` : '0%' }}
            />
          </div>
        ))}
      </div>

      {/* Header */}
      <div className="absolute top-4 left-0 right-0 z-10 flex items-center justify-between px-4 pt-6">
        <div className="flex items-center gap-2">
          <div className={`w-9 h-9 rounded-full flex items-center justify-center text-white text-sm font-bold ${getColor(group.name)}`}>
            {group.photo ? <img src={group.photo} className="w-full h-full rounded-full object-cover" alt="" /> : getInitials(group.name)}
          </div>
          <div>
            <p className="text-white text-sm font-semibold drop-shadow">{group.name}</p>
            <p className="text-white/70 text-xs">
              {story.created_date ? new Date(story.created_date).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : ''}
            </p>
          </div>
        </div>
        <button onClick={onClose} className="p-2 text-white hover:text-white/80">
          <X className="w-6 h-6" />
        </button>
      </div>

      {/* Media */}
      <div className="flex-1 flex items-center justify-center">
        {isVideo ? (
          <video
            key={story.file_url}
            src={story.file_url}
            autoPlay
            playsInline
            muted={false}
            className="max-w-full max-h-full object-contain"
          />
        ) : (
          <img
            key={story.file_url}
            src={story.file_url}
            alt=""
            className="max-w-full max-h-full object-contain"
            draggable={false}
          />
        )}
      </div>

      {/* Caption */}
      {story.caption && (
        <div className="absolute bottom-16 left-0 right-0 px-6 text-center">
          <p className="text-white text-sm bg-black/40 rounded-xl px-3 py-2">{story.caption}</p>
        </div>
      )}

      {/* Tap zones */}
      <div className="absolute inset-0 flex pointer-events-none">
        <div className="flex-1 pointer-events-auto" onClick={goPrev} />
        <div className="flex-1 pointer-events-auto" onClick={goNext} />
      </div>
    </div>
  );
}

// ─── Stories Bar ──────────────────────────────────────────────────────────────
export default function StoriesBar({ currentUser }) {
  const [stories, setStories] = useState([]);
  const [viewerOpen, setViewerOpen] = useState(false);
  const [viewerGroupIdx, setViewerGroupIdx] = useState(0);
  const [uploading, setUploading] = useState(false);
  const fileRef = useRef();

  useEffect(() => {
    loadStories();
  }, []);

  const loadStories = async () => {
    const now = new Date();
    try {
      const all = await base44.entities.Story.list('-created_date', 100);
      const active = all.filter(s => !s.expires_at || new Date(s.expires_at) > now);
      setStories(active);
    } catch (err) {
      console.error('Failed to load stories:', err);
      toast.error('Could not load stories.');
    }
  };

  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    const isVideo = file.type.startsWith('video/');
    try {
      const { file_url } = await base44.integrations.Core.UploadFile({ file });
      const expires = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      const newStory = await base44.entities.Story.create({
        user_email: currentUser.email,
        user_name: currentUser.display_name || currentUser.full_name || currentUser.email,
        user_photo: currentUser.profile_photo || null,
        file_url,
        media_type: isVideo ? 'video' : 'image',
        viewed_by: [currentUser.email],
        expires_at: expires,
      });
      setStories(prev => [newStory, ...prev]);
    } catch (err) {
      console.error('Failed to upload story:', err);
      toast.error('Failed to upload story. Please try again.');
    } finally {
      setUploading(false);
      e.target.value = '';
    }
  };

  // Group stories by user
  const grouped = [];
  const seen = new Map();
  stories.forEach(s => {
    if (!seen.has(s.user_email)) {
      seen.set(s.user_email, grouped.length);
      grouped.push({ email: s.user_email, name: s.user_name, photo: s.user_photo, stories: [s] });
    } else {
      grouped[seen.get(s.user_email)].stories.push(s);
    }
  });

  // Put current user's stories first
  const myIdx = grouped.findIndex(g => g.email === currentUser?.email);
  if (myIdx > 0) {
    const [me] = grouped.splice(myIdx, 1);
    grouped.unshift(me);
  }

  const openViewer = (idx) => {
    setViewerGroupIdx(idx);
    setViewerOpen(true);
  };

  const myStories = grouped.find(g => g.email === currentUser?.email);
  const hasUnseenStory = (group) =>
    group.stories.some(s => !s.viewed_by?.includes(currentUser?.email));

  return (
    <>
      <div className="flex-shrink-0 bg-card border-b border-border">
        <div className="flex items-center gap-3 px-3 py-2 overflow-x-auto scrollbar-hide">
          {/* Add story button (own avatar) */}
          <div className="flex flex-col items-center gap-1 flex-shrink-0">
            <button
              onClick={() => fileRef.current?.click()}
              className="relative"
              disabled={uploading}
            >
              <div className={`w-14 h-14 rounded-full border-2 ${myStories ? 'border-primary' : 'border-dashed border-muted-foreground'} flex items-center justify-center overflow-hidden`}>
                {currentUser?.profile_photo ? (
                  <img src={currentUser.profile_photo} alt="" className="w-full h-full object-cover" />
                ) : (
                  <div className={`w-full h-full flex items-center justify-center text-white font-bold ${getColor(currentUser?.display_name || currentUser?.full_name || '')}`}>
                    {getInitials(currentUser?.display_name || currentUser?.full_name || '')}
                  </div>
                )}
              </div>
              <div className="absolute -bottom-0.5 -right-0.5 w-5 h-5 rounded-full bg-primary border-2 border-card flex items-center justify-center">
                <Plus className="w-3 h-3 text-white" />
              </div>
              {uploading && (
                <div className="absolute inset-0 rounded-full bg-black/40 flex items-center justify-center">
                  <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
                </div>
              )}
            </button>
            <span className="text-[10px] text-muted-foreground leading-none">My Story</span>
            <input ref={fileRef} type="file" accept="image/*,video/*" className="hidden" onChange={handleUpload} />
          </div>

          {/* Other users' stories */}
          {grouped
            .filter(g => g.email !== currentUser?.email)
            .map((group, i) => {
              const unseen = hasUnseenStory(group);
              const actualIdx = grouped.indexOf(group);
              return (
                <div key={group.email} className="flex flex-col items-center gap-1 flex-shrink-0">
                  <button onClick={() => openViewer(actualIdx)}>
                    <div className={`w-14 h-14 rounded-full p-0.5 ${unseen ? 'bg-gradient-to-tr from-primary to-blue-400' : 'bg-muted'}`}>
                      <div className="w-full h-full rounded-full border-2 border-card overflow-hidden">
                        {group.photo ? (
                          <img src={group.photo} alt="" className="w-full h-full object-cover" />
                        ) : (
                          <div className={`w-full h-full flex items-center justify-center text-white font-bold text-sm ${getColor(group.name)}`}>
                            {getInitials(group.name)}
                          </div>
                        )}
                      </div>
                    </div>
                  </button>
                  <span className="text-[10px] text-muted-foreground leading-none max-w-[56px] truncate">
                    {group.name?.split(' ')[0]}
                  </span>
                </div>
              );
            })}
        </div>
      </div>

      {viewerOpen && grouped.length > 0 && (
        <StoryViewer
          groups={grouped}
          startGroupIndex={viewerGroupIdx}
          currentUser={currentUser}
          onClose={() => setViewerOpen(false)}
        />
      )}
    </>
  );
}