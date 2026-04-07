import { base44 } from '@/api/base44Client';
import { MessageCircle } from 'lucide-react';

export default function WelcomeScreen() {
  return (
    <div className="h-screen flex flex-col items-center justify-center bg-background px-6">
      {/* Logo */}
      <div className="w-20 h-20 rounded-full bg-primary flex items-center justify-center mb-6 shadow-lg">
        <MessageCircle className="w-10 h-10 text-white" />
      </div>

      <h1 className="text-2xl font-bold text-foreground mb-2">Telegram</h1>
      <p className="text-sm text-muted-foreground mb-10 text-center">
        Sign in to your account to continue
      </p>

      {/* Sign in button */}
      <button
        onClick={() => base44.auth.redirectToLogin()}
        className="w-full max-w-xs py-3 rounded-xl bg-primary text-primary-foreground font-semibold text-sm hover:opacity-90 active:scale-95 transition-all shadow-md"
      >
        Sign In / Create Account
      </button>

      {/* Terms */}
      <p className="text-xs text-muted-foreground mt-8 text-center max-w-xs leading-relaxed">
        By continuing, you agree to our{' '}
        <span className="text-primary">Terms of Service</span> and{' '}
        <span className="text-primary">Privacy Policy</span>.
      </p>
    </div>
  );
}