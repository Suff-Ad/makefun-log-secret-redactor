// Fastest Log Secret Redactor: mask API keys, emails and card numbers,
// in the brief's order, leaving every other byte untouched.
//
// The input is handled as a latin1 string. Every character the three
// patterns name is ASCII, and JavaScript word characters are
// [A-Za-z0-9_] with or without the u flag, so latin1 bytes and
// UTF-8-decoded text match identically; writing latin1 reproduces the
// untouched bytes exactly (multi-byte characters are never split).
//
// Keys and cards use the brief's regexes directly: V8's native search
// beats hand-anchored scans for those two. Emails cannot use their
// regex directly: it retries its local-part run from every word
// character, which is quadratic in long runs. Instead a native
// /@domain/ search finds each '@' whose domain matches
// [A-Za-z0-9.-]+\.[A-Za-z]{2,} (the same greedy domain the email
// pattern backtracks to), and a short backward scan finds the local
// part: the maximal [A-Za-z0-9._%+-] run ending before the '@',
// clamped to the previous match's end. That is exactly the email
// pattern's leftmost match for that '@'; an '@' with no local run is
// skipped, and the search resumes after the domain match, which
// contains no further '@'.
//
// The optimizing JIT tiers and concurrent GC marking are switched off
// through node:v8: this program's own JavaScript is a few short loops
// around native regex searches, so in a fresh process the background
// compilation and marking threads cost more CPU than they save.

const fs = process.getBuiltinModule ? process.getBuiltinModule('fs') : require('node:fs');
(process.getBuiltinModule ? process.getBuiltinModule('v8') : require('node:v8'))
  .setFlagsFromString('--no-opt --no-sparkplug --no-concurrent-marking');

const inDir = process.argv[2] || '/input';
const outDir = process.argv[3] || '/output';
const name = fs.readdirSync(inDir)[0];
const id = name.endsWith('.in') ? name.slice(0, -3) : name;
let s = fs.readFileSync(inDir + '/' + name, 'latin1');

// Pass 1: API keys.
s = s.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');

// Pass 2: emails, anchored on '@' + domain.
s = emailPass(s);

// Pass 3: card numbers.
s = s.replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');

fs.writeFileSync(outDir + '/' + id + '.out', s, 'latin1');

function emailPass(s) {
  const re = /@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  let pieces = null, last = 0, m;
  while ((m = re.exec(s)) !== null) {
    const p = m.index, e = re.lastIndex;
    let i = p - 1;
    while (i >= last) {
      const c = s.charCodeAt(i);
      if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
          c === 95 || c === 46 || c === 37 || c === 43 || c === 45) i--;
      else break;
    }
    const start = i + 1;
    if (start >= p) continue;
    if (!pieces) pieces = [];
    pieces.push(s.slice(last, start), '[EMAIL]');
    last = e;
  }
  if (!pieces) return s;
  pieces.push(s.slice(last));
  return pieces.join('');
}
