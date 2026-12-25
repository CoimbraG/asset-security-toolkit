// File discovery, format detection by content and per-file audit.
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");
const { inspectRoblox, inspectLuau, inspectImage, inspectAudio, inspectText } = require("./inspect");
const { classify } = require("./classify");

const SCANNER_VERSION = 2; // bump when rules change: cached scans are redone
const ZIP_LIMITS = { entries: 2000, totalBytes: 2 ** 30, ratio: 200 };
const TEXT_EXT = new Set(["txt", "md", "json", "csv", "xml", "toml", "yml", "yaml", "html", "css", "js", "ts", "py", "sh", "bash", "bat", "cmd", "ps1"]);
const EXPECTED = { rbxm: "roblox", rbxl: "roblox", rbxmx: "roblox", rbxlx: "roblox", png: "png", jpg: "jpeg", jpeg: "jpeg", webp: "webp", psd: "psd", mp3: "mp3", ogg: "ogg", zip: "zip", blend: "blend" };

const extOf = file => path.extname(file).slice(1).toLowerCase();
const isInside = (dir, target) => { const r = path.relative(path.resolve(dir), path.resolve(target)); return r === "" || (r !== ".." && !r.startsWith(".." + path.sep) && !path.isAbsolute(r)); };

// Links are skipped, so the audit never leaves the chosen folder.
function* walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) { if (entry.name !== ".git") yield* walk(full); }
    else if (entry.isFile()) yield full;
  }
}

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    fs.createReadStream(file).on("data", d => hash.update(d)).on("error", reject).on("end", () => resolve(hash.digest("hex")));
  });
}

function sniff(file) {
  const head = Buffer.alloc(256);
  const fd = fs.openSync(file, "r");
  let size;
  try { size = fs.readSync(fd, head, 0, 256, 0); } finally { fs.closeSync(fd); }
  if (!size) return "empty";
  const t = head.toString("latin1", 0, size), ext = extOf(file);
  if (t.startsWith("MZ") || t.startsWith("\x7fELF") || /^(\xcf\xfa\xed\xfe|\xce\xfa\xed\xfe|\xfe\xed\xfa[\xce\xcf])/.test(t)) return "executable";
  if (t.startsWith("<roblox!") || /<roblox[\s>]/.test(t)) return "roblox";
  if (t.startsWith("\x89PNG")) return "png";
  if (t.startsWith("\xff\xd8\xff")) return "jpeg";
  if (t.startsWith("RIFF") && t.slice(8, 12) === "WEBP") return "webp";
  if (t.startsWith("8BPS")) return "psd";
  if (t.startsWith("OggS")) return "ogg";
  if (t.startsWith("ID3") || (ext === "mp3" && head[0] === 0xff && (head[1] & 0xe0) === 0xe0)) return "mp3";
  if (/^PK(\x03\x04|\x05\x06)/.test(t)) return "zip";
  if (t.startsWith("BLENDER") || (ext === "blend" && /^(\x28\xb5\x2f\xfd|\x1f\x8b)/.test(t))) return "blend";
  if (ext === "lua" || ext === "luau") return "luau";
  if (TEXT_EXT.has(ext)) return "text";
  return "unknown";
}

// Reads only the ZIP central directory; nothing is extracted.
function inspectZip(buf) {
  const r = { kind: "archive", problems: [], nested_archives: [], executable_like: [], entries: 0, expanded_bytes: 0 };
  let end = buf.length - 22;
  while (end >= 0 && end >= buf.length - 65557 && buf.readUInt32LE(end) !== 0x06054b50) end--;
  if (end < 0 || end < buf.length - 65557) return { kind: "error", error: "ZIP sem diretório central" };
  const total = buf.readUInt16LE(end + 10);
  let pos = buf.readUInt32LE(end + 16);
  if (total === 0xffff || pos === 0xffffffff) return { kind: "error", error: "ZIP64 não suportado" };
  for (let i = 0; i < total; i++) {
    if (pos + 46 > buf.length || buf.readUInt32LE(pos) !== 0x02014b50) return { kind: "error", error: "diretório central do ZIP corrompido" };
    const nameLen = buf.readUInt16LE(pos + 28);
    const name = buf.toString("utf8", pos + 46, pos + 46 + nameLen);
    r.entries++;
    r.expanded_bytes += buf.readUInt32LE(pos + 24);
    if (buf.readUInt16LE(pos + 8) & 1) r.problems.push(`entrada com senha: ${name}`);
    if (/^([\\/]|[a-z]:)|(^|[\\/])\.\.([\\/]|$)/i.test(name)) r.problems.push(`path traversal: ${name}`);
    if (buf.readUInt32LE(pos + 38) >>> 28 === 0xa) r.problems.push(`link simbólico: ${name}`);
    if (/\.(zip|rar|7z|tar|gz|tgz|bz2|xz|zst)$/i.test(name)) r.nested_archives.push(name);
    if (/\.(exe|dll|bat|cmd|ps1|vbs|js|jar|msi|scr|com|sh|py)$/i.test(name)) r.executable_like.push(name);
    pos += 46 + nameLen + buf.readUInt16LE(pos + 30) + buf.readUInt16LE(pos + 32);
  }
  const ratio = r.expanded_bytes / buf.length;
  if (r.entries > ZIP_LIMITS.entries) r.problems.push(`entradas demais (${r.entries})`);
  if (r.expanded_bytes > ZIP_LIMITS.totalBytes) r.problems.push("tamanho expandido acima de 1 GiB");
  if (ratio > ZIP_LIMITS.ratio) r.problems.push(`razão de compressão ${Math.round(ratio)}x (possível bomba)`);
  return r;
}

// Opens the file in Blender with scripts disabled. Only used when the user passes --blender.
function inspectBlend(file, blender) {
  if (!blender) return { kind: "unsupported", problems: ["use --blender <caminho do Blender> para inspecionar .blend"] };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "asset-security-"));
  const out = path.join(dir, "blend.json");
  try {
    execFileSync(blender, ["-b", "--factory-startup", "--disable-autoexec", path.resolve(file), "--python", path.join(__dirname, "blend_inspect.py"), "--", out], { stdio: "pipe", timeout: 180000 });
    const r = JSON.parse(fs.readFileSync(out, "utf8"));
    for (const t of r.texts) { t.scan = inspectText(Buffer.from(t.content), `${t.name}.py`); delete t.content; }
    return { kind: "blend", ...r };
  } catch (e) {
    return { kind: "error", error: `o Blender não leu o arquivo: ${String(e.stderr || e.message).trim().slice(-200)}` };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

function inspectFile(file, { blender } = {}) {
  const format = sniff(file), ext = extOf(file);
  let scan;
  try {
    if (format === "executable") scan = { kind: "executable", disguised: !["exe", "dll", "so", "dylib"].includes(ext), extension: ext && `.${ext}` };
    else if (format === "roblox") scan = inspectRoblox(fs.readFileSync(file));
    else if (format === "luau") scan = inspectLuau(fs.readFileSync(file), path.basename(file));
    else if (["png", "jpeg", "webp", "psd"].includes(format)) scan = inspectImage(fs.readFileSync(file), format);
    else if (["mp3", "ogg"].includes(format)) scan = inspectAudio(fs.readFileSync(file), format);
    else if (format === "zip") scan = inspectZip(fs.readFileSync(file));
    else if (format === "blend") scan = inspectBlend(file, blender);
    else if (format === "text") scan = inspectText(fs.readFileSync(file), path.basename(file));
    else scan = { kind: "unsupported", problems: ["formato sem inspetor"] };
  } catch (e) { scan = { kind: "error", error: e.message }; }
  if (EXPECTED[ext] && EXPECTED[ext] !== format && format !== "executable") scan.mismatch = `a extensão .${ext} não corresponde ao conteúdo (${format})`;
  return { ...scan, format };
}

function auditFile(file, { blender, modules, review } = {}) {
  const scan = inspectFile(file, { blender });
  return { scan, verdict: classify(scan, path.basename(file), { modules, review }) };
}

module.exports = { SCANNER_VERSION, walk, isInside, sha256File, sniff, inspectZip, inspectFile, auditFile };
