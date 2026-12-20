// Fastest Log Secret Redactor: Mask PII & Keys
//
// Reads the only file in /input (<id>.in) and writes /output/<id>.out with,
// in order: API keys -> [KEY], emails -> [EMAIL], cards -> [CARD], every
// other byte unchanged.
//
// The text is handled as latin1 (one char per byte). Every character the
// three patterns name is ASCII, and bytes >= 128 are non-word characters
// just like the non-ASCII characters they encode in UTF-8, so matches are
// identical to working on the decoded text while all other bytes pass
// through exactly.
//
// Keys and cards use the brief's regexes directly. The email regex is the
// slow pass (the engine retries its local part at almost every word
// character), so emails are found by scanning for '@' instead, which is
// exactly equivalent: for a given '@' the local part is the maximal run of
// local characters before it, and the domain part ends at the last dot in
// the maximal domain run that is followed by at least two letters (the
// greedy domain giving characters back), with the letter run after that
// dot taken whole. A failed '@' can never be part of a later match, since
// '@' is in neither character class.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character classes for the email pass, indexed by byte value.
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1; // 0-9
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // A-Z
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // a-z
LOCAL[95] = LOCAL[37] = LOCAL[43] = 1; // _ % +
LOCAL[46] = LOCAL[45] = DOMAIN[46] = DOMAIN[45] = 1; // . -

function redactEmails(s) {
  const n = s.length;
  const parts = [];
  let last = 0; // output is copied from here; also the resume point
  let search = 0;
  let at;
  while ((at = s.indexOf('@', search)) !== -1) {
    let i = at - 1;
    while (i >= last && LOCAL[s.charCodeAt(i)]) i--;
    const start = i + 1;
    if (start === at) {
      search = at + 1;
      continue;
    }
    let j = at + 1;
    while (j < n && DOMAIN[s.charCodeAt(j)]) j++;
    // Last dot with a non-empty domain part before it and >= 2 letters after.
    let dot = -1;
    for (let k = j - 1; k > at + 1; k--) {
      if (
        s.charCodeAt(k) === 46 &&
        k + 2 < j &&
        LETTER[s.charCodeAt(k + 1)] &&
        LETTER[s.charCodeAt(k + 2)]
      ) {
        dot = k;
        break;
      }
    }
    if (dot === -1) {
      // No '@' can hide inside the domain run, so skip past it.
      search = j > at + 1 ? j : at + 1;
      continue;
    }
    let end = dot + 1;
    while (end < n && LETTER[s.charCodeAt(end)]) end++;
    parts.push(s.slice(last, start), '[EMAIL]');
    last = end;
    search = end;
  }
  if (parts.length === 0) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];
const text = readFileSync(inDir + '/' + name, 'latin1');
const out = redactEmails(
  text.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'),
).replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');
writeFileSync(outDir + '/' + name.replace(/\.in$/, '.out'), out, 'latin1');
