import { MessageCircle, Shield, Users, Zap } from 'lucide-react';
import { base44 } from '@/api/base44Client';

export default function WelcomeScreen() {
  return (
    <div className="h-screen flex flex-col items-center justify-center bg-gradient-to-br from-primary/10 via-background to-primary/5 px-6">
      {/* Logo */}
      <div className="w-24 h-24 rounded-full bg-primary flex items-center justify-center mb-6 shadow-2xl">
        <MessageCircle className="w-12 h-12 text-white" />
      </div>

      <h1 className="text-3xl font-bold text-foreground mb-2">Velochat</h1>
      <p className="text-muted-foreground text-center text-sm mb-10 max-w-xs">
        Fast, private, and secure messaging for everyone.
      </p>

      {/* Features */}
      <div className="w-full max-w-sm space-y-3 mb-10">
        {[
          { icon: Shield, label: 'End-to-end encrypted chats' },
          { icon: Users, label: 'Create groups & channels' },
          { icon: Zap, label: 'Real-time messaging' },
        ].map(({ icon: Icon, label }) => (
          <div key={label} className="flex items-center gap-3 px-4 py-3 rounded-2xl bg-card border border-border shadow-sm">
            <div className="w-9 h-9 rounded-full bg-primary/10 flex items-center justify-center flex-shrink-0">
              <Icon className="w-4 h-4 text-primary" />
            </div>
            <span className="text-sm font-medium text-foreground">{label}</span>
          </div>
        ))}
      </div>

      {/* Auth buttons */}
      <div className="w-full max-w-sm space-y-3">
        <button
          onClick={() => base44.auth.redirectToLogin()}
          className="w-full py-3 rounded-2xl bg-primary text-primary-foreground font-semibold text-sm hover:opacity-90 transition-opacity shadow-lg"
        >
          Sign In
        </button>
        <button
          onClick={() => base44.auth.redirectToLogin()}
          className="w-full py-3 rounded-2xl bg-card border border-border text-foreground font-semibold text-sm hover:bg-secondary transition-colors"
        >
          Create Account
        </button>
      </div>

      <p className="text-xs text-muted-foreground mt-6 text-center">
        By continuing, you agree to our Terms of Service and Privacy Policy.
      </p>
    </div>
  );
}