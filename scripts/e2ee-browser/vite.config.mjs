import { fileURLToPath } from 'node:url';
import path from 'node:path';
const here = path.dirname(fileURLToPath(import.meta.url));
export default {
  root: here,
  logLevel: 'warn',
  resolve: {
    alias: [
      { find: '@/lib/supabase', replacement: path.join(here, 'fake-supabase.js') },
      { find: '@', replacement: path.resolve(here, '../../src') },
    ],
  },
};
