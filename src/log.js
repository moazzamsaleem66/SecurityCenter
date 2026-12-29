'use strict';
// Debug log: one plain-text file so a problem on someone else's machine can be diagnosed by sending that file.
// Contains paths, step names, timings and error messages. Never file contents or secrets.
const fs = require('fs'), os = require('os'), path = require('path');
const FILE = process.env.SECSCAN_LOG || path.join(os.homedir(), '.secscan-debug.log');
const MAX = 2 * 1024 * 1024;

const fmt = a => a.map(x => x instanceof Error ? (x.stack || x.message) : typeof x === 'string' ? x : JSON.stringify(x)).join(' ');
function write(level, args) {
  try {
    if (fs.existsSync(FILE) && fs.statSync(FILE).size > MAX) fs.writeFileSync(FILE, fs.readFileSync(FILE, 'utf8').slice(-MAX / 2));   // keep the newest half
    fs.appendFileSync(FILE, `${new Date().toISOString()} [${level}] ${fmt(args)}\n`);
  } catch { /* logging must never break the tool */ }
}
const read = () => { try { return fs.readFileSync(FILE, 'utf8'); } catch { return '(log is empty)'; } };

module.exports = { file: FILE, read, info: (...a) => write('info', a), warn: (...a) => write('warn', a), error: (...a) => write('error', a) };
