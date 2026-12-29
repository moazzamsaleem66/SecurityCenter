'use strict';
const crypto = require('crypto'), cp = require('child_process');

const SEV = ['info', 'low', 'medium', 'high', 'critical'];
const sha = (s, n = 16) => crypto.createHash('sha1').update(String(s)).digest('hex').slice(0, n);
const norm = s => String(s).replace(/\s+/g, ' ').trim();
const down = s => SEV[Math.max(0, SEV.indexOf(s) - 1)];
const now = () => new Date().toISOString();

const run = (cmd, args = [], o = {}) => {
  // timeout: spawnSync blocks the whole server, so a hung child (e.g. `where` scanning a dead network drive in PATH) must not freeze it forever
  const r = cp.spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 256 << 20, timeout: 30000, ...o });
  return { ok: r.status === 0, out: r.stdout || '', err: r.stderr || '', status: r.status };
};
// cached 60 s: each lookup spawns a process, which is slow on Windows (antivirus) and runs on every dashboard refresh
const hasCache = new Map();
const has = c => { const h = hasCache.get(c); if (h && Date.now() - h.t < 60000) return h.v; const v = run(process.platform === 'win32' ? 'where' : 'which', [c], { timeout: 4000 }).ok; hasCache.set(c, { t: Date.now(), v }); return v; };

// async exec with timeout; never throws
// Windows: npm-installed tools (claude, code, semgrep…) are .cmd shims that spawn() cannot run without a shell
const win = process.platform === 'win32';
const wq = a => /[\s"&|<>^()%!]/.test(a) ? `"${String(a).replace(/"/g, '""')}"` : String(a);
const shim = (cmd, args) => win && !/\.exe$/i.test(cmd) ? { cmd, args: args.map(wq), shell: true } : { cmd, args, shell: false };

const exec = (cmd, args, { cwd, input, timeout = 300000, shell = false } = {}) => new Promise(res => {
  let out = '', err = '', p;
  if (!shell) ({ cmd, args, shell } = shim(cmd, args));
  try { p = cp.spawn(cmd, args, { cwd, shell }); } catch (e) { return res({ ok: false, out, err: String(e) }); }
  const t = setTimeout(() => p.kill('SIGKILL'), timeout);
  p.stdout.on('data', d => out += d);
  p.stderr.on('data', d => err += d);
  p.on('error', e => { clearTimeout(t); res({ ok: false, out, err: String(e) }); });
  p.on('close', c => { clearTimeout(t); res({ ok: c === 0, out, err, status: c }); });
  p.stdin.on('error', () => {});
  p.stdin.end(input == null ? undefined : input);
});

module.exports = { SEV, sha, norm, down, now, run, has, exec, shim };
