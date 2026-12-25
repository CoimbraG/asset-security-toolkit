// Rewrites a SEPARATE copy of a Roblox file, commenting out only the script lines the static audit confirms as malicious
// (hidden/obfuscated remote require, decoded payloads, loadstring, blocked modules), then audits the result again in memory.
const crypto = require("crypto");
const zlib = require("zlib");
const { lz4Block, protectCdata, SCRIPT_CLASSES } = require("./rbx_format");
const { inspectRoblox, analyzeSource } = require("./inspect");
const { classify } = require("./classify");

const ZSTD_MAGIC = 0xfd2fb528;
const BLOCKING = ["HIGH_RISK", "CRITICAL"];
const sha = b => crypto.createHash("sha256").update(b).digest("hex");

// Rules whose flagged lines are removable without guessing intent. Webhooks, obfuscated VMs and
// LinkedSource are not here: removing them means removing a whole script, which needs a human decision.
const LINE_RULES = new Set(["whitespace_hidden_code", "fenv_require_id", "require_computed_id", "decoded_payload", "loadstring"]);

function linesToRemove(source, remote) {
  const a = analyzeSource(source);
  const cut = new Map(); // line number -> rule
  for (const f of a.findings) {
    if (!BLOCKING.includes(f.sev) || !LINE_RULES.has(f.rule)) continue;
    for (let n = f.line; n <= (f.end || f.line); n++) cut.set(n, f.rule);
  }
  for (const r of a.requires) {
    const verdict = r.id && remote[r.id]?.verdict;
    if ((r.kind === "remote" || r.kind === "computed") && (r.hidden || r.kind === "computed" || BLOCKING.includes(verdict ?? "HIGH_RISK")) && !cut.has(r.line)) for (let n = r.line; n <= (r.end || r.line); n++) cut.set(n, `require(${r.id ?? "?"})`);
  }
  return cut;
}

// Returns the sanitized source, or null when nothing in it is removable.
function sanitizeSource(source, remote) {
  const cut = linesToRemove(source, remote);
  if (!cut.size) return null;
  const eol = source.includes("\r\n") ? "\r\n" : "\n";
  const lines = source.split(/\r?\n/);
  for (const [n, rule] of cut) {
    const i = n - 1;
    if (i < 0 || i >= lines.length) continue;
    const hidden = lines[i].match(/^(.*?\S)\s{100,}\S/); // legit code followed by a payload pushed off-screen
    lines[i] = (hidden ? hidden[1] + " " : "") + `-- [SANITIZED] removido: ${rule}`;
  }
  return lines.join(eol);
}

function rewriteBinary(buf, edit) {
  const parts = [buf.subarray(0, 32)];
  const classNames = new Map();
  let pos = 32, changed = 0;
  while (pos + 16 <= buf.length) {
    const name = buf.toString("latin1", pos, pos + 4).replace(/\0/g, "");
    const compressed = buf.readUInt32LE(pos + 4), size = buf.readUInt32LE(pos + 8);
    const raw = buf.subarray(pos + 16, pos + 16 + (compressed || size));
    const chunkEnd = pos + 16 + (compressed || size);
    const data = () => compressed ? (raw.readUInt32LE(0) === ZSTD_MAGIC ? zlib.zstdDecompressSync(raw) : lz4Block(raw, size)) : raw;
    let replacement = null;
    if (name === "INST") { const d = data(); const l = d.readUInt32LE(4); classNames.set(d.readUInt32LE(0), d.toString("utf8", 8, 8 + l)); }
    if (name === "PROP") {
      const d = data();
      const nameLen = d.readUInt32LE(4);
      if (d.toString("utf8", 8, 8 + nameLen) === "Source" && SCRIPT_CLASSES.has(classNames.get(d.readUInt32LE(0))) && d[8 + nameLen] === 0x01) {
        const head = d.subarray(0, 9 + nameLen), strings = [];
        let p = 9 + nameLen, touched = false;
        while (p + 4 <= d.length) {
          const len = d.readUInt32LE(p), bytes = d.subarray(p + 4, p + 4 + len);
          const next = edit(bytes);
          if (next !== null) { touched = true; changed++; }
          strings.push(next ?? bytes);
          p += 4 + len;
        }
        if (touched) {
          const body = Buffer.concat([head, ...strings.flatMap(s => { const l = Buffer.alloc(4); l.writeUInt32LE(s.length); return [l, s]; })]);
          const h = Buffer.alloc(16); h.write("PROP", 0, "latin1"); h.writeUInt32LE(0, 4); h.writeUInt32LE(body.length, 8); // compressed=0: stored uncompressed (valid format)
          replacement = Buffer.concat([h, body]);
        }
      }
    }
    parts.push(replacement ?? buf.subarray(pos, chunkEnd));
    pos = chunkEnd;
    if (name === "END") break;
  }
  parts.push(buf.subarray(pos)); // trailing bytes (normally empty) kept as-is
  return { buf: Buffer.concat(parts), changed };
}

function rewriteXml(text, edit) {
  let changed = 0;
  const { masked, expand, textOf } = protectCdata(text);
  const out = masked.replace(/(<ProtectedString\b[^>]*\bSource\b[^>]*>)([\s\S]*?)(<\/ProtectedString\s*>)/g, (all, open, body, close) => {
    const next = edit(Buffer.from(textOf(body), "utf8"));
    if (next === null) return all;
    changed++;
    const s = next.toString("utf8");
    // Always escaped text or one CDATA section; "]]>" cannot appear inside CDATA.
    return open + (s.includes("]]>") ? s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;") : `<![CDATA[${s}]]>`) + close;
  });
  return { buf: Buffer.from(expand(out, body => `<![CDATA[${body}]]>`), "utf8"), changed };
}

// Sanitizes a Roblox file buffer. Sources whose bytes are not valid UTF-8 are never rewritten.
function sanitizeBuffer(buf, remote) {
  const memo = new Map();
  const edit = bytes => {
    const key = sha(bytes);
    if (!memo.has(key)) {
      const text = bytes.toString("utf8");
      const next = Buffer.from(text, "utf8").equals(bytes) ? sanitizeSource(text, remote) : null;
      memo.set(key, next === null ? null : Buffer.from(next, "utf8"));
    }
    return memo.get(key);
  };
  return buf.subarray(0, 8).toString("latin1") === "<roblox!" ? rewriteBinary(buf, edit) : rewriteXml(buf.toString("utf8"), edit);
}

// Returns the rewritten bytes and whether they are worth keeping. Never writes anything.
function sanitizeFile(buf, fileName, modules = {}) {
  const before = inspectRoblox(buf);
  const { buf: out, changed } = sanitizeBuffer(buf, modules);
  if (!changed) return { ok: false, changed, reasons: ["nenhuma linha removível com segurança (VM ofuscada, webhook ou LinkedSource exigem decisão humana)"] };
  const after = inspectRoblox(out);
  const audit = classify(after, fileName, { modules });
  const same = before.instances_total === after.instances_total && before.scripts_total === after.scripts_total;
  const blocked = [audit.technical, audit.account].filter(d => BLOCKING.includes(d.level)).flatMap(d => d.reasons);
  return { ok: same && !blocked.length, changed, out, sha256: sha(out), reasons: same ? blocked : ["a estrutura mudou ao regravar"], audit };
}

module.exports = { sanitizeSource, sanitizeBuffer, sanitizeFile };
