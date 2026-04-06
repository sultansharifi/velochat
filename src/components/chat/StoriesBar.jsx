import { useState, useEffect } from 'react';
import { Plus, X, ChevronLeft, ChevronRight } from 'lucide-react';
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

function StoryViewer({ stories, startIdx, onClose, currentUserEmail }) {
  const [idx, setIdx] = useState(startIdx);
  const story = stories[idx];

  useEffect(() => {
    // Mark as viewed
    if (story && !story.viewed_by?.includes(currentUserEmail)) {
      const viewed = [...(story.viewed_by || []), currentUserEmail];
      base44.entities.Story.update(story.id, { viewed_by: viewed });
    }
  }, [idx]);

  useEffect(() => {
    const timer = setTimeout(() => {
      if (idx < stories.length - 1) setIdx(i => i + 1);
      else onClose();
    }, 5000);
    return () => clearTimeout(timer);
  }, [idx]);

  return (
    <div className="fixed inset-0 z-50 bg-black flex flex-col" onClick={onClose}>
      {/* Progress bars */}
      <div className="flex gap-1 px-3 pt-3 pb-2" onClick={e => e.stopPropagation()}>
        {stories.map((_, i) => (
          <div key={i} className="flex-1 h-0.5 rounded-full bg-white/30 overflow-hidden">
            <div className={`h-full bg-white transition-all duration-5000 ${i < idx ? 'w-full' : i === idx ? 'w-full animate-none' : 'w-0'}`} />
          </div>
        ))}
      </div>

      {/* Header */}
      <div className="flex items-center gap-3 px-4 py-2" onClick={e => e.stopPropagation()}>
        <div className={`w-9 h-9 rounded-full flex items-center justify-center text-white text-sm font-bold ${getColor(story.user_name)}`}>
          {story.user_photo ? <img src={story.user_photo} className="w-full h-full rounded-full object-cover" alt="" /> : getInitials(story.user_name)}
        </div>
        <div>
          <p className="text-white text-sm font-semibold">{story.user_name}</p>
          <p className="text-white/60 text-xs">{new Date(story.created_date).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</p>
        </div>
        <button className="ml-auto p-1" onClick={onClose}><X className="w-5 h-5 text-white" /></button>
      </div>

      {/* Media */}
      <div className="flex-1 relative" onClick={e => e.stopPropagation()}>
        {story.media_type === 'video'
          ? <video src={story.file_url} autoPlay loop className="w-full h-full object-contain" />
          : <img src={story.file_url} className="w-full h-full object-contain" alt="" />
        }
        {/* Tap left/right */}
        <button className="absolute left-0 top-0 w-1/3 h-full" onClick={() => idx > 0 ? setIdx(i => i - 1) : onClose()} />
        <button className="absolute right-0 top-0 w-1/3 h-full" onClick={() => idx < stories.length - 1 ? setIdx(i => i + 1) : onClose()} />
      </div>

      {story.caption && (
        <div className="px-4 py-3 bg-black/50">
          <p className="text-white text-sm">{story.caption}</p>
        </div>
      )}
    </div>
  );
}

export default function StoriesBar({ currentUser }) {
  const [stories, setStories] = useState([]);
  const [viewerStories, setViewerStories] = useState(null);
  const [viewerStart, setViewerStart] = useState(0);
  const [uploading, setUploading] = useState(false);

  useEffect(() => {
    const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    base44.entities.Story.filter({}, '-created_date', 50)
      .then(all => setStories(all.filter(s => s.created_date > cutoff)));
  }, []);

  // Group by user
  const grouped = {};
  stories.forEach(s => {
    if (!grouped[s.user_email]) grouped[s.user_email] = [];
    grouped[s.user_email].push(s);
  });
  const userGroups = Object.values(grouped);

  const myStories = grouped[currentUser?.email] || [];
  const hasMyStory = myStories.length > 0;

  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    const { file_url } = await base44.integrations.Core.UploadFile({ file });
    const isVideo = file.type.startsWith('video/');
    const newStory = await base44.entities.Story.create({
      user_email: currentUser.email,
      user_name: currentUser.display_name || currentUser.full_name,
      user_photo: currentUser.profile_photo || null,
      file_url,
      media_type: isVideo ? 'video' : 'image',
      viewed_by: [currentUser.email],
      expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    });
    setStories(prev => [newStory, ...prev]);
    setUploading(false);
  };

  const openStories = (userStories, startIdx = 0) => {
    setViewerStories(userStories);
    setViewerStart(startIdx);
  };

  if (userGroups.length === 0 && !hasMyStory) {
    // Show just "Add Story" button
    return (
      <div className="flex items-center gap-2 px-4 py-2 border-b border-border overflow-x-auto scrollbar-hide">
        <label className="flex flex-col items-center gap-1 flex-shrink-0 cursor-pointer">
          <div className="w-14 h-14 rounded-full bg-secondary flex items-center justify-center border-2 border-dashed border-border relative">
            {uploading
              ? <div className="w-5 h-5 border-2 border-primary border-t-transparent rounded-full animate-spin" />
              : <Plus className="w-5 h-5 text-muted-foreground" />}
          </div>
          <span className="text-[10px] text-muted-foreground whitespace-nowrap">My Story</span>
          <input type="file" accept="image/*,video/*" className="hidden" onChange={handleUpload} />
        </label>
      </div>
    );
  }

  return (
    <>
      <div className="flex items-center gap-3 px-3 py-2 border-b border-border overflow-x-auto scrollbar-hide">
        {/* Add story */}
        <label className="flex flex-col items-center gap-1 flex-shrink-0 cursor-pointer">
          <div className={`w-14 h-14 rounded-full flex items-center justify-center relative ${hasMyStory ? 'ring-2 ring-primary ring-offset-2 ring-offset-card' : 'border-2 border-dashed border-border bg-secondary'}`}>
            {currentUser?.profile_photo
              ? <img src={currentUser.profile_photo} className="w-full h-full rounded-full object-cover" alt="" />
              : <div className={`w-full h-full rounded-full flex items-center justify-center text-white font-bold text-sm ${getColor(currentUser?.full_name)}`}>{getInitials(currentUser?.display_name || currentUser?.full_name)}</div>}
            <div className="absolute bottom-0 right-0 w-5 h-5 rounded-full bg-primary flex items-center justify-center border-2 border-card">
              {uploading ? <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" /> : <Plus className="w-3 h-3 text-white" />}
            </div>
          </div>
          <span className="text-[10px] text-muted-foreground whitespace-nowrap">My Story</span>
          <input type="file" accept="image/*,video/*" className="hidden" onChange={handleUpload} />
        </label>

        {/* Other users' stories */}
        {userGroups.filter(g => g[0].user_email !== currentUser?.email).map((group) => {
          const allViewed = group.every(s => s.viewed_by?.includes(currentUser?.email));
          return (
            <button
              key={group[0].user_email}
              onClick={() => openStories(group)}
              className="flex flex-col items-center gap-1 flex-shrink-0"
            >
              <div className={`w-14 h-14 rounded-full p-0.5 ${allViewed ? 'bg-muted' : 'bg-gradient-to-tr from-yellow-400 via-pink-500 to-purple-600'}`}>
                <div className="w-full h-full rounded-full overflow-hidden border-2 border-card">
                  {group[0].user_photo
                    ? <img src={group[0].user_photo} className="w-full h-full object-cover" alt="" />
                    : <div className={`w-full h-full flex items-center justify-center text-white font-bold text-sm ${getColor(group[0].user_name)}`}>{getInitials(group[0].user_name)}</div>}
                </div>
              </div>
              <span className="text-[10px] text-muted-foreground whitespace-nowrap max-w-[56px] truncate">
                {group[0].user_name?.split(' ')[0]}
              </span>
            </button>
          );
        })}
      </div>

      {viewerStories && (
        <StoryViewer
          stories={viewerStories}
          startIdx={viewerStart}
          onClose={() => setViewerStories(null)}
          currentUserEmail={currentUser?.email}
        />
      )}
    </>
  );
}