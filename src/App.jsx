import { Toaster } from "@/components/ui/toaster"
import { QueryClientProvider } from '@tanstack/react-query'
import { queryClientInstance } from '@/lib/query-client'
import { BrowserRouter as Router, Route, Routes } from 'react-router-dom';
import PageNotFound from './lib/PageNotFound';
import { AuthProvider, useAuth } from '@/lib/AuthContext';
// Add page imports here
import ChatApp from './pages/ChatApp';
import WelcomeScreen from './components/chat/WelcomeScreen';

const AuthenticatedApp = () => {
  const { isLoadingAuth, isAuthenticated } = useAuth();

  // Show loading spinner while checking auth
  if (isLoadingAuth) {
    return (
      <div className="fixed inset-0 flex items-center justify-center">
        <div className="w-8 h-8 border-4 border-slate-200 border-t-slate-800 rounded-full animate-spin"></div>
      </div>
    );
  }

  // Show the sign-in / sign-up screen when unauthenticated
  if (!isAuthenticated) {
    return <WelcomeScreen />;
  }

  // Render the main app
  return (
    <Routes>
      <Route path="/" element={<ChatApp />} />
      <Route path="/chat/:id" element={<ChatApp />} />
      <Route path="/contacts" element={<ChatApp />} />
      <Route path="/calls" element={<ChatApp />} />
      <Route path="/settings" element={<ChatApp />} />
      <Route path="*" element={<PageNotFound />} />
    </Routes>
  );
};


function App() {

  return (
    <AuthProvider>
      <QueryClientProvider client={queryClientInstance}>
       <Router basename="/velochat">
          <AuthenticatedApp />
        </Router>
        <Toaster />
      </QueryClientProvider>
    </AuthProvider>
  )
}

export default App
