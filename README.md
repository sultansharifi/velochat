# Velochat

Velochat is an independent React chat application with a Supabase backend. It includes email authentication, user profiles, direct and group conversations, realtime messages, image/video/voice attachments, stories, call history, and WebRTC voice/video calling.

## Stack

- React 18 and Vite
- Tailwind CSS and Radix UI
- Supabase Auth, PostgreSQL, Realtime, and Storage
- WebRTC for browser-to-browser calls

## Prerequisites

- Node.js 20+
- npm
- A Supabase project, or Docker plus the Supabase CLI for local development

## Supabase setup

1. Create a Supabase project.
2. Open the Supabase SQL editor and run `supabase/migrations/20260715220000_initial_schema.sql`.
3. Copy `.env.example` to `.env.local`.
4. Set:

```env
VITE_SUPABASE_URL=https://your-project.supabase.co
VITE_SUPABASE_ANON_KEY=your-anon-key
```

The migration creates the application tables, indexes, row-level security policies, realtime publications, and the public `uploads` storage bucket.

## Local development

```bash
npm ci
npm run dev
```

Open the Vite URL shown in the terminal (normally `http://localhost:5173`).

## Quality checks

```bash
npm run lint
npm run typecheck
npm run build
```

## Optional local Supabase

With Docker running:

```bash
npx --yes supabase@2.39.2 start
npx --yes supabase@2.39.2 db reset
```

Use the local API URL and anon key printed by `supabase status` in `.env.local`.

To verify auth, RLS, profiles, PIN hashing, messages, stories, storage, and call history:

```bash
SUPABASE_URL=http://127.0.0.1:54321 \
SUPABASE_ANON_KEY=... \
SUPABASE_SERVICE_ROLE_KEY=... \
npm run test:smoke
```

## Deployment

Build the static frontend with `npm run build` and deploy the `dist` directory to any static hosting provider. Add `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` to the host's build environment. Configure the deployed URL in Supabase Auth → URL Configuration.
