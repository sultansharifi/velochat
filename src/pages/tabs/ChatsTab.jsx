import ChatSidebar from '../../components/chat/ChatSidebar';
import ChatWindow from '../../components/chat/ChatWindow';
import StoriesBar from '../../components/chat/StoriesBar';
import { AnimatePresence, motion } from 'framer-motion';

export default function ChatsTab({ conversations, activeConvId, currentUser, onSelect, onBack, onRefresh }) {
  const activeConversation = conversations.find(c => c.id === activeConvId);
  const isMobile = window.innerWidth < 768;

  return (
    <div className="flex flex-1 h-full overflow-hidden">
      {/* Sidebar */}
      <div className={`w-full md:w-[380px] lg:w-[420px] flex-shrink-0 h-full flex flex-col ${activeConvId ? 'hidden md:flex' : 'flex'}`}>
        <StoriesBar currentUser={currentUser} />
        <div className="flex-1 overflow-hidden">
          <ChatSidebar
            conversations={conversations}
            activeId={activeConvId}
            onSelect={onSelect}
            currentUser={currentUser}
            onRefresh={onRefresh}
          />
        </div>
      </div>

      {/* Chat window */}
      <div className={`flex-1 h-full relative overflow-hidden ${activeConvId ? 'flex' : 'hidden md:flex'}`}>
        <AnimatePresence mode="wait">
          {activeConvId ? (
            <motion.div
              key={activeConvId}
              className="absolute inset-0"
              initial={isMobile ? { x: '100%' } : { opacity: 0 }}
              animate={isMobile ? { x: 0 } : { opacity: 1 }}
              exit={isMobile ? { x: '100%' } : { opacity: 0 }}
              transition={{ type: 'tween', duration: 0.22 }}
            >
              <ChatWindow
                conversationId={activeConvId}
                conversation={activeConversation}
                currentUser={currentUser}
                onBack={onBack}
              />
            </motion.div>
          ) : (
            <motion.div
              key="empty"
              className="absolute inset-0 flex items-center justify-center bg-secondary/30"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
            >
              <div className="text-center">
                <div className="w-24 h-24 rounded-full bg-primary/10 flex items-center justify-center mx-auto mb-4">
                  <svg width="48" height="48" viewBox="0 0 24 24" fill="none" className="text-primary">
                    <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
                  </svg>
                </div>
                <h3 className="text-lg font-semibold text-foreground mb-1">Select a chat</h3>
                <p className="text-sm text-muted-foreground">Choose a conversation to start messaging</p>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
}