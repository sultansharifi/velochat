// Stand-in for src/lib/supabase.js used only by the E2EE browser test.
// Every call is forwarded to an in-memory "server" in the Node test runner
// (window.fakeBackend), which also lets the test play a malicious server.
const call = (op, args) => window.fakeBackend(op, { ...args, user: window.__user });

function query(table) {
  const q = { table, filters: [], single: false };
  const builder = {
    select() { return builder; },
    eq(col, val) { q.filters.push(['eq', col, val]); return builder; },
    in(col, vals) { q.filters.push(['in', col, vals]); return builder; },
    is(col, val) { q.filters.push(['is', col, val]); return builder; },
    maybeSingle() { q.single = true; return builder; },
    then(resolve, reject) { return call('select', q).then(resolve, reject); },
  };
  return builder;
}

const toB64 = async (blob) => {
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let s = '';
  bytes.forEach((b) => { s += String.fromCharCode(b); });
  return btoa(s);
};

export const supabase = {
  auth: { getUser: async () => ({ data: { user: window.__user }, error: null }) },
  rpc: (name, args) => call('rpc', { name, args }),
  from: (table) => query(table),
  storage: {
    from: () => ({
      upload: async (path, blob, opts) => call('upload', { path, data: await toB64(blob), contentType: opts?.contentType }),
      list: (folder, opts) => call('list', { folder, opts }),
      remove: (paths) => call('remove', { paths }),
      download: async (path) => {
        const r = await call('download', { path });
        if (r.error) return r;
        const bin = atob(r.data);
        return { data: new Blob([Uint8Array.from(bin, (c) => c.charCodeAt(0))]), error: null };
      },
    }),
  },
};
