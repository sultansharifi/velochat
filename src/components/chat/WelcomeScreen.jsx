import { useState } from 'react';
import { client } from '@/api/client';
import { MessageCircle, Mail, Lock, User, Eye, EyeOff, Loader2 } from 'lucide-react';

export default function WelcomeScreen() {
  const [mode, setMode] = useState('signin'); // signin | signup
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [loading, setLoading] = useState(false);
  const [needsConfirm, setNeedsConfirm] = useState(false);
  const [resending, setResending] = useState(false);

  const isUnconfirmed = (err) =>
    err?.code === 'email_not_confirmed' || /email not confirmed/i.test(err?.message || '');

  const handleResend = async () => {
    setError('');
    setInfo('');
    setResending(true);
    try {
      await client.auth.resendConfirmation(email);
      setInfo('Confirmation email sent. Open the link in it, then sign in. Check your spam folder too.');
    } catch (err) {
      setError(err?.message || 'Could not send the email. Please try again later.');
    } finally {
      setResending(false);
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    setNeedsConfirm(false);

    if (!email.trim() || !email.includes('@')) return setError('Please enter a valid email address.');
    if (password.length < 6) return setError('Password must be at least 6 characters.');

    setLoading(true);
    try {
      if (mode === 'signup') {
        const result = await client.auth.signUp(email, password, fullName.trim());
        if (!result.session) {
          setInfo('Account created. Please check your email (and spam folder) to confirm, then sign in.');
          setMode('signin');
          setNeedsConfirm(true);
        }
      } else {
        await client.auth.signInWithPassword(email, password);
      }
    } catch (err) {
      if (isUnconfirmed(err)) {
        setNeedsConfirm(true);
        setError('Your email is not confirmed yet. Open the link we emailed you, or send it again.');
      } else {
        setError(err?.message || 'Something went wrong. Please try again.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="h-screen flex flex-col items-center justify-center bg-background px-6">
      {/* Logo */}
      <div className="w-20 h-20 rounded-full bg-primary flex items-center justify-center mb-6 shadow-lg">
        <MessageCircle className="w-10 h-10 text-white" />
      </div>

      <h1 className="text-2xl font-bold text-foreground mb-2">Telegram</h1>
      <p className="text-sm text-muted-foreground mb-8 text-center">
        {mode === 'signup' ? 'Create your account to get started' : 'Sign in to your account to continue'}
      </p>

      <form onSubmit={handleSubmit} className="w-full max-w-xs space-y-3">
        {mode === 'signup' && (
          <div className="relative">
            <User className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
            <input
              type="text"
              value={fullName}
              onChange={e => setFullName(e.target.value)}
              placeholder="Full name"
              className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-secondary border border-border text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/40 transition-all"
            />
          </div>
        )}

        <div className="relative">
          <Mail className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
          <input
            type="email"
            value={email}
            onChange={e => setEmail(e.target.value)}
            placeholder="Email address"
            className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-secondary border border-border text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/40 transition-all"
          />
        </div>

        <div className="relative">
          <Lock className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
          <input
            type={showPassword ? 'text' : 'password'}
            value={password}
            onChange={e => setPassword(e.target.value)}
            placeholder="Password"
            className="w-full pl-10 pr-10 py-2.5 rounded-xl bg-secondary border border-border text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-primary/40 transition-all"
          />
          <button
            type="button"
            onClick={() => setShowPassword(!showPassword)}
            className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
          >
            {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
          </button>
        </div>

        {error && (
          <p className="text-sm text-destructive bg-destructive/10 rounded-lg px-3 py-2">{error}</p>
        )}
        {info && (
          <p className="text-sm text-primary bg-primary/10 rounded-lg px-3 py-2">{info}</p>
        )}
        {needsConfirm && mode === 'signin' && (
          <button
            type="button"
            onClick={handleResend}
            disabled={resending || !email.includes('@')}
            className="w-full py-2.5 rounded-xl border border-primary text-primary text-sm font-medium hover:bg-primary/10 transition-all flex items-center justify-center gap-2 disabled:opacity-60"
          >
            {resending && <Loader2 className="w-4 h-4 animate-spin" />}
            Resend confirmation email
          </button>
        )}

        <button
          type="submit"
          disabled={loading}
          className="w-full py-3 rounded-xl bg-primary text-primary-foreground font-semibold text-sm hover:opacity-90 active:scale-95 transition-all shadow-md flex items-center justify-center gap-2"
        >
          {loading && <Loader2 className="w-4 h-4 animate-spin" />}
          {mode === 'signup' ? 'Create Account' : 'Sign In'}
        </button>
      </form>

      <button
        onClick={() => { setMode(mode === 'signup' ? 'signin' : 'signup'); setError(''); setInfo(''); setNeedsConfirm(false); }}
        className="text-sm text-primary font-medium mt-5 hover:underline"
      >
        {mode === 'signup' ? 'Already have an account? Sign in' : "Don't have an account? Create one"}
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
