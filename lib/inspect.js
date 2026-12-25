// Static inspectors. Nothing here executes, loads or renders audited content.
const zlib = require("zlib");
const crypto = require("crypto");
const { parseRobloxFile } = require("./rbx_format");

const SNIPPET = 160;
const clip = s => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "·").trim().slice(0, SNIPPET);
const sha = s => crypto.createHash("sha256").update(s).digest("hex").slice(0, 16);

// ---------- script rules ----------
// base: CRITICAL | HIGH_RISK | REVIEW_REQUIRED | LOW_RISK (context adjustments happen in classify.js)
const SCRIPT_RULES = [
  ["remote_require", "HIGH_RISK", /\brequire\s*\(\s*(?:0x[0-9a-f]+|\d{6,})\s*\)/i, "require de módulo remoto por ID (código fora do arquivo, pode mudar a qualquer momento)"],
  ["require_computed_id", "CRITICAL", /\brequire\s*\(\s*(?:tonumber|math\.|string\.|[\d\s]+[+\-*/^%])/i, "require com ID calculado/ofuscado"],
  ["loadstring", "HIGH_RISK", /\bloadstring\s*\(/, "execução dinâmica de código a partir de string"],
  ["obfuscator", "CRITICAL", /\b(Luraph|IronBrew|MoonSec|PSU Obfuscator|Prometheus Obfuscator|obfuscated with|Synapse Xen)\b/i, "assinatura de ofuscador"],
  ["fenv", "REVIEW_REQUIRED", /\b(getfenv|setfenv)\s*\(/, "manipulação de ambiente (getfenv/setfenv)"],
  ["require_alias", "REVIEW_REQUIRED", /=\s*require\b(?!\s*[("'[{])/, "require guardado em variável: o destino da chamada não aparece na análise"],
  ["exfil_url", "HIGH_RISK", /(discord(?:app)?\.com\/api\/webhooks|pastebin\.com|hastebin|ghostbin|webhook\.site|ngrok|requestbin|pipedream)/i, "URL de webhook/paste externo (envio ou busca de dados fora da Roblox)"],
  ["insert_asset", "REVIEW_REQUIRED", /:\s*LoadAsset(?:Version)?\s*\(|\bgame:GetObjects\s*\(|AssetService\s*:\s*LoadAssetAsync|InsertService/i, "carrega asset/código em runtime"],
  ["exploit_api", "HIGH_RISK", /\b(getgenv|getrenv|getrawmetatable|hookfunction|hookmetamethod|setreadonly|make_writeable|newcclosure|checkcaller|getconnections|firetouchinterest|fireclickdetector|fireproximityprompt|setclipboard|writefile|readfile|isfile|getnamecallmethod|syn\.request|http_request|KRNL|Fluxus)\s*\(/, "API de executor de exploit (não existe na engine Roblox)"],
  ["script_injection", "REVIEW_REQUIRED", /\.Source\s*=(?!=)|Instance\.new\s*\(\s*["'](?:Script|LocalScript|ModuleScript)["']/, "cria/reescreve scripts (injeção quando vinda de plugin)"],
  ["destructive", "REVIEW_REQUIRED", /\bgame\s*:\s*Shutdown\s*\(|\b(?:workspace|game\.Workspace|game:GetService\(["']Workspace["']\))\s*:\s*ClearAllChildren\s*\(|\bgame\s*:\s*GetDescendants\s*\(\s*\)[\s\S]{0,80}Destroy/, "operação destrutiva em escala de jogo"],
  ["fenv_require_id", "CRITICAL", /getfenv\s*\(\s*\d*\s*\)\s*\[[^\]]+\]\s*\(\s*\d{6,}\s*\)/, "require remoto disfarçado via getfenv()[...] (técnica de backdoor)"],
  ["hidden_admin", "REVIEW_REQUIRED", /(?:\.UserId\s*==\s*\d{4,}|\b(?:plr|player|Player|speaker|user|client|p|v|owner)\.Name\s*==\s*["'][\w]{3,20}["'])[\s\S]{0,200}?(?:Kick|require|loadstring|:Ban|Admin|Owner|Whitelist)/, "privilégio para conta específica hardcoded"],
  ["teleport_hardcoded", "REVIEW_REQUIRED", /:Teleport(?:Async|ToPlaceInstance)?\s*\(\s*\d{6,}/, "teleporta jogadores para place fixo"],
  ["http_send", "LOW_RISK", /:\s*(?:PostAsync|RequestAsync)\s*\(/, "envio HTTP (POST/RequestAsync)"],
  ["http", "LOW_RISK", /HttpService[\s\S]{0,80}?GetAsync|\b[Hh]ttp\w*\s*:\s*GetAsync\s*\(|\bHttpGet(?:Async)?\s*\(/, "requisição HTTP GET"],
  ["teleport", "LOW_RISK", /TeleportService|:Teleport(?:Async|ToPlaceInstance)?\s*\(/, "teleporte"],
  ["purchase_prompt", "LOW_RISK", /:Prompt(?:Product|GamePass|Purchase|Premium|Bundle)\w*\s*\(/, "prompt de compra"],
  ["kick", "LOW_RISK", /:Kick\s*\(/, "expulsa jogador"],
];
// Tokens must stand alone: long encoded data contains the same prefixes by chance.
const SECRET_RE = /(-----BEGIN [A-Z ]*PRIVATE KEY-----|_\|WARNING:-DO-NOT-SHARE-THIS|(?<![\w+\/-])(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{32,}|xox[bap]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})(?![\w+\/=-]))/;
const OBF_IDENT = /\b(?:[Il1]{2}[Il1_]{6,}|_0x[0-9a-f]{4,})\b/g;
const LONG_LINE = 3000;
const ADMIN_MARKER = /\b(Adonis|HD ?Admin|Kohl'?s ?Admin|Basic Admin Essentials|Cmdr|Kohls|Commander)\b/i;
const DISGUISE_NAME = /^(vaccine|anti.?(virus|lag|exploit|hack)|virus.?(remover|scanner)|lag.?(fix|remover)|fix|thumbnailcamera|weld|qperfectionweld|ragdoll|lighting|sound|camera|stats?|lag|\s*)$/i;
const SUSPECT_DECODED = /require|loadstring|getfenv|setfenv|HttpService|GetAsync|PostAsync|webhook|https?:\/\/|InsertService|LoadAsset/i;
const URL_IN_CODE = /https?:\/\/[^\s"'<>\\)\]]{3,200}/gi;

function decodePayloads(line) {
  const out = [];
  for (const m of line.matchAll(/string\.char\s*\(\s*((?:\d{1,3}\s*,\s*){7,}\d{1,3})\s*\)/g)) out.push(String.fromCharCode(...m[1].split(",").map(Number)));
  for (const m of line.matchAll(/(["'])((?:\\\d{1,3}|\\x[0-9a-fA-F]{2}){4,})\1/g)) out.push(m[2].replace(/\\x([0-9a-fA-F]{2})|\\(\d{1,3})/g, (_, h, d) => String.fromCharCode(h ? parseInt(h, 16) : +d)));
  for (const m of line.matchAll(/(["'])([^"'\n]{6,300})\1\s*\)?\s*:\s*reverse\s*\(\s*\)|string\.reverse\s*\(\s*(["'])([^"'\n]{6,300})\3\s*\)/g)) out.push([...(m[2] || m[4])].reverse().join(""));
  for (const m of line.matchAll(/["']([A-Za-z0-9+/]{80,}={0,2})["']/g)) {
    const t = Buffer.from(m[1], "base64").toString("latin1");
    if (/^[\x09\x0a\x0d\x20-\x7e]+$/.test(t)) out.push(t);
  }
  return out;
}

function requireTargets(line) {
  const targets = [];
  for (const m of line.matchAll(/\brequire\s*\(\s*([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
    const arg = m[1].trim();
    if (/^(?:0x[0-9a-f]+|\d+)$/i.test(arg)) { targets.push({ kind: "remote", id: String(Number(arg)) }); continue; }
    if (/tonumber|math\.|^[\d\s+\-*/^%().'"]+$/.test(arg)) {
      // static decode of the hidden ID when it is only escaped digits/concatenated literals
      const digits = arg.replace(/\\x([0-9a-fA-F]{2})|\\(\d{1,3})/g, (_, h, d) => String.fromCharCode(h ? parseInt(h, 16) : +d)).replace(/tonumber|[\s()'".]/g, "");
      targets.push({ kind: "computed", arg: clip(arg), ...(/^\d{6,}$/.test(digits) ? { id: String(Number(digits)) } : {}) });
      continue;
    }
    const name = (arg.match(/(?:WaitForChild|FindFirstChild\w*)\s*\(\s*["']([^"']+)["'][^)]*\)\s*$/) || arg.match(/\[\s*["']([^"']+)["']\s*\]\s*$/) || arg.match(/\.([A-Za-z_]\w*)\s*$/) || [])[1];
    targets.push(name ? { kind: "local", name } : { kind: "variable", arg: clip(arg) });
  }
  return targets;
}

function analyzeSource(src) {
  const findings = [];
  const requires = [];
  const urls = new Set();
  const lines = src.split(/\r?\n/);
  let obfIdents = 0;
  const add = (rule, sev, detail, line, text, extra) => findings.push({ rule, sev, detail, line, end: line, snippet: clip(text), ...extra });
  lines.forEach((text, i) => {
    const n = i + 1;
    if (SECRET_RE.test(text)) add("secret", "HIGH_RISK", "possível credencial/chave", n, "[omitido]");
    // Code can follow a block comment closed on the same line: --[[x]] require(1234567)
    if (/^\s*--\[=*\[/.test(text)) text = text.replace(/--\[(=*)\[.*?\]\1\]/g, "");
    if (/^\s*--/.test(text)) return;
    const indent = text.length - text.trimStart().length;
    if (indent >= 150 && text.trim()) {
      const dangerous = /require|getfenv|setfenv|loadstring|string\.char|\\\d{2,3}|InsertService|LoadAsset|HttpService|GetAsync|PostAsync|return\s*\(\s*function/.test(text);
      add("whitespace_hidden_code", dangerous ? "CRITICAL" : "REVIEW_REQUIRED", `código após ${indent} espaços (escondido fora da tela do editor)${dangerous ? " com chamada sensível" : ""}`, n, text.trim());
    }
    else if (text.length > LONG_LINE) {
      const obf = /return\s*\(\s*function\s*\(|string\.char|(?:\\\d{2,3}){20,}|\b[lI]{3,}[lI_]{5,}/.test(text);
      if (obf) add("obfuscated_vm", "HIGH_RISK", `linha com ${text.length} caracteres no padrão de VM/loader ofuscado`, n, text.slice(0, 100));
      else add("long_line", "LOW_RISK", `linha com ${text.length} caracteres (dados/código minificado)`, n, text.slice(0, 100));
    }
    for (const [rule, sev, re, detail] of SCRIPT_RULES) if (re.test(text)) add(rule, sev, detail, n, text);
    obfIdents += (text.match(OBF_IDENT) || []).length;
    for (const d of decodePayloads(text)) add("decoded_payload", SUSPECT_DECODED.test(d) ? "CRITICAL" : "LOW_RISK", SUSPECT_DECODED.test(d) ? "payload codificado que revela chamada sensível" : "string codificada sem conteúdo sensível", n, text, { decoded: clip(d) });
    for (const t of requireTargets(text)) requires.push({ ...t, line: n });
    for (const m of text.matchAll(/getfenv\s*\(\s*\d*\s*\)\s*\[[^\]]+\]\s*\(\s*(\d{6,})\s*\)/g)) requires.push({ kind: "remote", id: String(Number(m[1])), line: n, hidden: true });
    for (const m of text.matchAll(URL_IN_CODE)) urls.add(m[0]);
  });
  // multi-line patterns (e.g. hidden admin check spanning lines) on the joined source
  const multi = src.replace(/--\[(=*)\[[\s\S]*?\]\1\]|--[^\n]*/g, "");
  for (const [rule, sev, re, detail] of SCRIPT_RULES.filter(r => ["hidden_admin", "destructive"].includes(r[0]))) {
    const m = multi.match(re);
    if (m && !findings.some(f => f.rule === rule)) {
      const start = src.slice(0, Math.max(0, src.indexOf(m[0].slice(0, 40)))).split("\n").length;
      findings.push({ rule, sev, detail, line: start, end: start + m[0].split("\n").length - 1, snippet: clip(m[0]) });
    }
  }
  // Remote require split across lines or with a comment inside the call.
  for (const m of multi.matchAll(/\brequire\s*\(\s*(0x[0-9a-f]+|\d{6,})\s*\)/gi)) {
    const id = String(Number(m[1]));
    if (requires.some(r => r.id === id)) continue;
    const last = lines.findIndex(l => l.includes(m[1])) + 1 || 1;
    let line = last;
    while (line > 1 && !/\brequire\b/.test(lines[line - 1])) line--;
    let end = last; // up to the closing parenthesis, so removing the call leaves valid Luau
    while (end < lines.length && !lines[end - 1].includes(")")) end++;
    findings.push({ rule: "remote_require", sev: "HIGH_RISK", detail: "require de módulo remoto por ID, dividido para dificultar a leitura", line, end, snippet: clip(`require(${m[1]})`) });
    requires.push({ kind: "remote", id, line, end });
  }
  if (obfIdents >= 20) add("obfuscated_identifiers", "HIGH_RISK", `${obfIdents} identificadores no padrão de ofuscador (IlIl1/_0x)`, 1, "");
  return { lines: lines.length, findings, requires, urls: [...urls], admin_marker: (src.match(ADMIN_MARKER) || [])[0] || null };
}

// ---------- text content (names, UI text, string literals) ----------
const CONTENT_RULES = [
  ["sexual", /\b(porn\w*|hentai|nsfw|nudes?|nudity|naked|sexy|sexual|boobs?|tits|penis|vagina|pussy|horny|onlyfans|xnxx|xvideos|rule ?34|r34|bdsm|putaria|buceta|piroca|safadinh\w*|pelad[ao]s?|transar|sexo)\b/i],
  ["hate_extremism", /\b(nigg\w*|faggot\w*|fags?|retarded|retards|kike|chink|tranny|nazis?|nazism|hitler|swastika|sieg heil|ku klux|1488|white power)\b/i],
  ["profanity", /\b(fuck\w*|shit\w*|bitch\w*|asshole|bastard|cunt|motherf\w*|stfu|porra|caralh\w*|putas?|puto|foda-?se|fodid[ao]|merda|cuz[aã]o|arrombad\w*|vsf|pqp|fdp)\b/i],
  ["selfharm_sexual_violence", /\b(suicid\w*|self[- ]?harm|kill yourself|se mata|rape|raped|estupr\w*)\b/i],
  ["violence_game", /\b(gore|decapitat\w*|dismember\w*|tortur\w*)\b/i],
  ["drugs", /\b(cocaine|coca[ií]na|heroin|maconha|ecstasy|crack pipe|meth lab)\b/i],
  ["off_platform_link", /\b(discord\.gg\/\w+|discord(?:app)?\.com\/invite|youtube\.com\/|youtu\.be\/|tiktok\.com\/|twitter\.com\/|x\.com\/\w|instagram\.com\/|t\.me\/|twitch\.tv\/|patreon\.com\/|paypal\.me)/i],
];
const IP_RULE = /\b(naruto|one ?piece|dragon ?ball|pok[eé]mon|pikachu|marvel|spider-?man|avengers|batman|superman|disney|mickey|star ?wars|jedi|minecraft|fortnite|super ?mario|nintendo|sonic the|sega|demon ?slayer|kimetsu|jujutsu|bleach|attack on titan|shingeki|my hero academia|genshin|gta ?(?:v|5|vi)|call of duty|ferrari|lamborghini|bugatti|porsche|mclaren|bmw|mercedes|toyota|nissan|chevrolet|ford mustang|tesla|audi|koenigsegg|harry potter|hogwarts|shrek|spongebob|among us|five nights|fnaf|squid game|stranger things|godzilla|transformers|lego|coca-?cola|nike|adidas|supreme|gucci)\b/i;

function contentHits(text) {
  const hits = [];
  if (/[\u0000-\u0008\u000e-\u001f\ufffd]/.test(text.slice(0, 2000)) || /^\s*\d+\s*$/.test(text)) return hits; // binary blobs and pure numbers are not text
  text = text.replace(/\S{40,}/g, " "); // encoded data (base64/base85) produces accidental matches
  for (const [cat, re] of CONTENT_RULES) { const m = text.match(re); if (m) hits.push({ cat, term_hash: sha(m[0].toLowerCase()), length: m[0].length }); }
  return hits;
}
const ipHit = text => { const m = text.match(IP_RULE); return m ? m[0] : null; };

// ---------- Roblox files ----------
const inspectRoblox = buf => inspectParsed(parseRobloxFile(buf));

// A loose .lua/.luau file goes through the same rules as a script inside a model.
function inspectLuau(buf, fileName) {
  const base = fileName.replace(/\.luau?$/i, "");
  const className = /\.server$/i.test(base) ? "Script" : /\.client$/i.test(base) ? "LocalScript" : "ModuleScript";
  const name = base.replace(/\.(server|client)$/i, "");
  const source = buf.toString("utf8");
  const assetIds = [...new Set([...source.matchAll(/rbxassetid:\/\/(\d+)/gi)].map(m => m[1]))];
  return inspectParsed({ format: "luau", classCounts: { [className]: 1 }, names: [name], texts: [], assetIds, urls: [], structure: { instances: 1, consistent: true }, scripts: [{ className, name, source, linkedSource: "", path: fileName, disabled: false }] });
}

function inspectParsed(parsed) {
  const sources = {}; // src_hash -> analysis (only non-trivial)
  const memo = new Map(), srcByHash = new Map();
  const modules = Object.create(null);
  const instances = [];
  let clean = 0, disabled = 0, lines = 0;
  for (const s of parsed.scripts) {
    const h = sha(s.source);
    if (!memo.has(h)) { memo.set(h, analyzeSource(s.source)); srcByHash.set(h, s.source); }
    const a = memo.get(h);
    lines += a.lines;
    if (s.disabled) disabled++;
    if (s.className === "ModuleScript") (modules[s.name] ??= []).push(h);
    const extra = [];
    if (s.linkedSource) extra.push({ rule: "linked_source", sev: "HIGH_RISK", detail: "LinkedSource remoto (código carregado de fora do arquivo)", line: 0, end: 0, snippet: clip(s.linkedSource) });
    if (!s.name.trim() || /[\u200b-\u200f\u2060\ufeff]/.test(s.name)) extra.push({ rule: "hidden_name", sev: "REVIEW_REQUIRED", detail: "nome vazio/invisível", line: 0, end: 0, snippet: JSON.stringify(s.name) });
    if (a.findings.length || a.requires.length || extra.length) {
      sources[h] ??= { ...a };
      instances.push({ path: clip(s.path || s.name), cls: s.className, name: clip(s.name), disabled: s.disabled, h, extra, disguise: DISGUISE_NAME.test(s.name) });
    } else clean++;
  }
  const content = [];
  for (const t of parsed.texts) for (const hit of contentHits(t.value)) content.push({ where: `${clip(t.path)} [${t.prop}]`, ...hit });
  for (const s of parsed.scripts) for (const hit of contentHits(s.name)) content.push({ where: `${clip(s.path)} [Name]`, ...hit });
  for (const [i, n] of parsed.names.entries()) if (i < 200000) for (const hit of contentHits(n)) content.push({ where: `instância '${clip(n).slice(0, 60)}' [Name]`, ...hit });
  // string literals in scripts: one entry per unique source
  for (const [h, a] of memo) {
    const src = srcByHash.get(h);
    const hits = (src.match(/"[^"\n]{2,200}"|'[^'\n]{2,200}'/g) || []).flatMap(l => contentHits(l.slice(1, -1)))
      .filter((h, i, arr) => arr.findIndex(x => x.cat === h.cat && x.term_hash === h.term_hash) === i);
    if (hits.length) for (const hit of hits) content.push({ where: `literal em script ${h}`, ...hit });
  }
  const ipNames = [...new Set(parsed.names.slice(0, 200000).map(ipHit).filter(Boolean).map(x => x.toLowerCase()))].slice(0, 20);
  const classCounts = parsed.classCounts;
  return {
    kind: "roblox", format: parsed.format, structure: parsed.structure,
    place: !!classCounts.Workspace, instances_total: parsed.structure.instances,
    scripts_total: parsed.scripts.length, scripts_unique_sources: memo.size, script_lines: lines, scripts_disabled: disabled, scripts_clean: clean,
    plugin_like: !!(classCounts.Plugin || classCounts.PluginToolbar) || parsed.scripts.some(s => /\bplugin\s*:\s*(CreateToolbar|GetMouse|Activate|CreateDockWidgetPluginGui)/.test(s.source)),
    media_classes: Object.fromEntries(["Decal", "Texture", "ImageLabel", "ImageButton", "Sound", "MeshPart", "SpecialMesh", "SurfaceAppearance", "VideoFrame", "Shirt", "Pants", "ShirtGraphic"].filter(c => classCounts[c]).map(c => [c, classCounts[c]])),
    asset_refs: parsed.assetIds.length, asset_ids: parsed.assetIds.slice(0, 500),
    urls_non_script: parsed.urls.slice(0, 100),
    modules, sources, instances, content: content.slice(0, 500), content_total: content.length, ip_names: ipNames,
  };
}

// ---------- images ----------
function tiffInfo(buf) {
  // EXIF/TIFF IFD0: only flags fields relevant to privacy (GPS) and authorship (Artist/Copyright)
  if (buf.length < 8) return null;
  const le = buf.toString("latin1", 0, 2) === "II";
  const u16 = o => le ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
  const u32 = o => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  try {
    const ifd = u32(4), n = u16(ifd), out = {};
    const names = { 0x010f: "make", 0x0110: "model", 0x0131: "software", 0x013b: "artist", 0x8298: "copyright", 0x8825: "gps" };
    for (let i = 0; i < n && ifd + 2 + i * 12 + 12 <= buf.length; i++) {
      const e = ifd + 2 + i * 12, tag = u16(e), count = u32(e + 4);
      if (!names[tag]) continue;
      if (tag === 0x8825) { out.gps = true; continue; }
      const off = count > 4 ? u32(e + 8) : e + 8;
      out[names[tag]] = clip(buf.toString("latin1", off, Math.min(off + count, buf.length)).replace(/\0+$/, ""));
    }
    return out;
  } catch { return { error: "EXIF ilegível" }; }
}
const xmpInfo = s => ({ creator: clip((s.match(/<dc:creator>[\s\S]*?<rdf:li[^>]*>([^<]+)/) || [])[1] || ""), rights: clip((s.match(/<dc:rights>[\s\S]*?<rdf:li[^>]*>([^<]+)/) || [])[1] || ""), tool: clip((s.match(/xmp:CreatorTool(?:="|>)([^"<]+)/) || [])[1] || "") });
const sniffTrailing = b => { const t = b.toString("latin1", 0, Math.min(b.length, 64)); return /^PK\x03\x04/.test(t) ? "zip" : /^MZ/.test(t) ? "executável" : /^Rar!/.test(t) ? "rar" : /<script|<\?php|<html/i.test(b.toString("latin1", 0, Math.min(b.length, 4096))) ? "script/html" : /^\0*$/.test(t) ? "zeros" : "dados"; };

function inspectImage(buf, format) {
  const r = { kind: "image", format, problems: [], metadata: {} };
  if (format === "png") {
    if (buf.toString("latin1", 1, 4) !== "PNG") { r.problems.push("assinatura PNG inválida"); return r; }
    let pos = 8, end = -1, crcBad = 0, frames = 0;
    const chunks = {};
    while (pos + 12 <= buf.length) {
      const len = buf.readUInt32BE(pos), type = buf.toString("latin1", pos + 4, pos + 8);
      if (pos + 12 + len > buf.length) { r.problems.push(`chunk ${type} truncado`); break; }
      const data = buf.subarray(pos + 8, pos + 8 + len);
      if ((zlib.crc32(buf.subarray(pos + 4, pos + 8 + len)) >>> 0) !== buf.readUInt32BE(pos + 8 + len)) crcBad++;
      chunks[type] = (chunks[type] || 0) + 1;
      if (type === "IHDR") Object.assign(r, { width: data.readUInt32BE(0), height: data.readUInt32BE(4), bit_depth: data[8], color_type: data[9], alpha: [4, 6].includes(data[9]) || !!chunks.tRNS });
      if (type === "acTL") frames = data.readUInt32BE(0);
      if (type === "tEXt" || type === "iTXt" || type === "zTXt") {
        const key = data.toString("latin1", 0, Math.min(79, data.indexOf(0) < 0 ? 79 : data.indexOf(0)));
        let val = data.subarray(key.length + 1);
        try { if (type === "zTXt") val = zlib.inflateSync(val.subarray(1)); } catch { /* keep raw */ }
        const s = val.toString("utf8");
        (r.metadata.text ??= []).push({ key: clip(key), length: s.length, has_url: /https?:\/\//i.test(s), has_code: /<script|function\s*\(|require\(|eval\(/i.test(s) });
        if (/XML:com\.adobe\.xmp/.test(key)) r.metadata.xmp = xmpInfo(s);
      }
      if (type === "eXIf") r.metadata.exif = tiffInfo(data);
      pos += 12 + len;
      if (type === "IEND") { end = pos; break; }
    }
    r.chunks = chunks;
    if (crcBad) r.problems.push(`${crcBad} chunk(s) com CRC inválido`);
    if (end < 0) r.problems.push("sem IEND (arquivo truncado/malformado)");
    else if (end < buf.length) { r.trailing_bytes = buf.length - end; r.trailing_type = sniffTrailing(buf.subarray(end)); }
    if (frames) r.animation_frames = frames;
    const known = new Set(["IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "tEXt", "zTXt", "iTXt", "bKGD", "pHYs", "sBIT", "tIME", "hIST", "sPLT", "eXIf", "acTL", "fcTL", "fdAT", "cICP", "mDCV", "cLLI"]);
    const unknown = Object.keys(chunks).filter(c => !known.has(c));
    if (unknown.length) r.unknown_chunks = unknown;
  } else if (format === "jpeg") {
    let pos = 2, sos = -1;
    while (pos + 4 <= buf.length) {
      if (buf[pos] !== 0xff) { r.problems.push(`marcador inválido em ${pos}`); break; }
      const marker = buf[pos + 1];
      if (marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) { pos += 2; continue; }
      const len = buf.readUInt16BE(pos + 2), seg = buf.subarray(pos + 4, pos + 2 + len);
      if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) Object.assign(r, { height: seg.readUInt16BE(1), width: seg.readUInt16BE(3), components: seg[5] });
      if (marker === 0xe1 && seg.toString("latin1", 0, 4) === "Exif") r.metadata.exif = tiffInfo(seg.subarray(6));
      if (marker === 0xe1 && seg.toString("latin1", 0, 28).startsWith("http://ns.adobe.com/xap")) r.metadata.xmp = xmpInfo(seg.toString("utf8"));
      if (marker === 0xed) r.metadata.photoshop_iptc = true;
      if (marker === 0xfe) r.metadata.comment = clip(seg.toString("latin1"));
      if (marker === 0xda) { sos = pos; break; }
      pos += 2 + len;
    }
    const eoi = buf.lastIndexOf(Buffer.from([0xff, 0xd9]));
    if (sos < 0) r.problems.push("sem SOS (sem dados de imagem)");
    if (eoi < 0) r.problems.push("sem EOI (truncado)");
    else if (eoi + 2 < buf.length) { r.trailing_bytes = buf.length - eoi - 2; r.trailing_type = sniffTrailing(buf.subarray(eoi + 2)); }
  } else if (format === "webp") {
    const riff = buf.readUInt32LE(4) + 8;
    if (buf.toString("latin1", 8, 12) !== "WEBP") r.problems.push("cabeçalho WEBP inválido");
    if (riff > buf.length) r.problems.push("RIFF declara mais bytes que o arquivo");
    else if (riff + (riff & 1) < buf.length) { r.trailing_bytes = buf.length - riff; r.trailing_type = sniffTrailing(buf.subarray(riff)); }
    const chunks = {};
    for (let pos = 12; pos + 8 <= Math.min(riff, buf.length);) {
      const type = buf.toString("latin1", pos, pos + 4).trim(), len = buf.readUInt32LE(pos + 4), data = buf.subarray(pos + 8, pos + 8 + len);
      chunks[type] = (chunks[type] || 0) + 1;
      if (type === "VP8X") Object.assign(r, { width: 1 + data.readUIntLE(4, 3), height: 1 + data.readUIntLE(7, 3), alpha: !!(data[0] & 0x10) });
      if (type === "VP8" && !r.width) Object.assign(r, { width: data.readUInt16LE(6) & 0x3fff, height: data.readUInt16LE(8) & 0x3fff });
      if (type === "VP8L" && !r.width) { const b = data.readUInt32LE(1); Object.assign(r, { width: (b & 0x3fff) + 1, height: ((b >> 14) & 0x3fff) + 1, alpha: !!((b >> 28) & 1) }); }
      if (type === "EXIF") r.metadata.exif = tiffInfo(data);
      if (type === "XMP") r.metadata.xmp = xmpInfo(data.toString("utf8"));
      pos += 8 + len + (len & 1);
    }
    r.chunks = chunks;
    if (chunks.ANMF) r.animation_frames = chunks.ANMF;
  } else if (format === "psd") {
    if (buf.toString("latin1", 0, 4) !== "8BPS") r.problems.push("assinatura PSD inválida");
    else Object.assign(r, { version: buf.readUInt16BE(4), channels: buf.readUInt16BE(12), height: buf.readUInt32BE(14), width: buf.readUInt32BE(18), depth: buf.readUInt16BE(22), color_mode: buf.readUInt16BE(24) });
  }
  if (r.width && r.height && (r.width > 16384 || r.height > 16384)) r.problems.push(`dimensões fora do normal ${r.width}x${r.height}`);
  return r;
}

// ---------- audio ----------
function decodeId3Text(b) {
  const enc = b[0], body = Buffer.from(b.subarray(1));
  try {
    if (enc === 2) body.subarray(0, body.length & ~1).swap16();
    const s = enc === 1 || enc === 2 ? body.toString("utf16le").replace(/^[\ufeff\ufffe]/, "") : body.toString(enc === 3 ? "utf8" : "latin1");
    return clip(s.replace(/\0/g, " "));
  } catch { return "[texto ilegível]"; }
}
function inspectAudio(buf, format) {
  const r = { kind: "audio", format, problems: [], tags: {} };
  if (format === "mp3") {
    let pos = 0;
    if (buf.toString("latin1", 0, 3) === "ID3") {
      const ver = buf[3], size = (buf[6] << 21) | (buf[7] << 14) | (buf[8] << 7) | buf[9];
      r.id3 = `2.${ver}`;
      for (let p = 10; p + 10 <= Math.min(10 + size, buf.length);) {
        const id = buf.toString("latin1", p, p + 4);
        if (!/^[A-Z0-9]{4}$/.test(id)) break;
        const len = ver === 4 ? (buf[p + 4] << 21) | (buf[p + 5] << 14) | (buf[p + 6] << 7) | buf[p + 7] : buf.readUInt32BE(p + 4);
        const data = buf.subarray(p + 10, p + 10 + len);
        if (/^T/.test(id) && id !== "TXXX") r.tags[id] = decodeId3Text(data);
        if (id === "COMM") r.tags.COMM = decodeId3Text(Buffer.concat([data.subarray(0, 1), data.subarray(4)]));
        if (/^W/.test(id)) (r.tags.urls ??= []).push(clip(data.toString("latin1").replace(/\0/g, " ")));
        if (id === "APIC") r.embedded_picture = { bytes: len, mime: clip(data.toString("latin1", 1, data.indexOf(0, 1))) };
        p += 10 + len;
      }
      pos = 10 + size;
    }
    while (pos < buf.length && buf[pos] === 0) pos++;
    if (!(buf[pos] === 0xff && (buf[pos + 1] & 0xe0) === 0xe0)) r.problems.push("sem frame MPEG após o cabeçalho");
    if (buf.toString("latin1", buf.length - 128, buf.length - 125) === "TAG") r.tags.id3v1_title = clip(buf.toString("latin1", buf.length - 125, buf.length - 95).replace(/\0/g, ""));
  } else if (format === "ogg") {
    let pos = 0, pages = 0;
    while (pos + 27 <= buf.length && buf.toString("latin1", pos, pos + 4) === "OggS") {
      const segs = buf[pos + 26];
      let body = 0;
      for (let i = 0; i < segs; i++) body += buf[pos + 27 + i];
      pos += 27 + segs + body; pages++;
    }
    r.pages = pages;
    if (pos < buf.length) { r.trailing_bytes = buf.length - pos; r.trailing_type = sniffTrailing(buf.subarray(pos)); }
    const vc = buf.indexOf("\x03vorbis", 0, "latin1"), oc = buf.indexOf("OpusTags", 0, "latin1");
    const start = vc >= 0 ? vc + 7 : oc >= 0 ? oc + 8 : -1;
    if (start > 0) {
      try {
        let p = start + 4 + buf.readUInt32LE(start);
        const n = Math.min(buf.readUInt32LE(p), 64); p += 4;
        for (let i = 0; i < n; i++) { const l = buf.readUInt32LE(p); const kv = buf.toString("utf8", p + 4, p + 4 + l); p += 4 + l; const [k, ...v] = kv.split("="); r.tags[clip(k).toUpperCase()] = clip(v.join("=")); }
      } catch { r.problems.push("comentários Vorbis ilegíveis"); }
    }
  }
  return r;
}

// ---------- text and package scripts ----------
const PY_RULES = [
  ["process_exec", /\b(os\.system|os\.popen|subprocess\.|pty\.spawn)\b/, "executa comandos do sistema"],
  ["dynamic_code", /\b(eval|exec|compile|__import__)\s*\(/, "execução dinâmica de código"],
  ["network", /\b(urllib|requests\.|http\.client|socket\.|ftplib|smtplib)\b/, "acesso à rede"],
  ["file_delete", /\b(os\.remove|os\.unlink|shutil\.rmtree|os\.rmdir)\b/, "apaga arquivos"],
  ["blender_handlers", /bpy\.app\.handlers|register\s*\(\s*\)|bpy\.utils\.register/, "registra handlers/operadores no Blender"],
];
const SH_RULES = [
  ["remote_pipe", /(curl|wget)[^|\n]*\|\s*(ba|z)?sh/, "baixa e executa script remoto"],
  ["recursive_delete", /\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r/, "remoção recursiva"],
  ["network", /\b(curl|wget|nc|ssh|scp)\b/, "acesso à rede"],
  ["privilege", /\b(sudo|chmod\s+\+x|chown)\b/, "privilégio/permissão"],
];
function inspectText(buf, fileName) {
  const s = buf.toString("utf8");
  const r = { kind: "text", lines: s.split("\n").length, findings: [], urls: [...new Set(s.match(/https?:\/\/[^\s"'<>)\]]{3,200}/gi) || [])].slice(0, 50).map(clip), content: contentHits(s) };
  const lines = s.split(/\r?\n/);
  const rules = /\.py$/i.test(fileName) ? PY_RULES : /\.(sh|bash)$/i.test(fileName) ? SH_RULES : [];
  lines.forEach((t, i) => {
    if (SECRET_RE.test(t)) r.findings.push({ rule: "secret", detail: "possível credencial/chave", line: i + 1, end: i + 1, snippet: "[omitido]" });
    if (/^\s*(#|--|\/\/)/.test(t)) return;
    for (const [rule, re, detail] of rules) if (re.test(t)) r.findings.push({ rule, detail, line: i + 1, end: i + 1, snippet: clip(t) });
  });
  return r;
}

module.exports = { inspectRoblox, inspectLuau, clip, inspectImage, inspectAudio, inspectText, analyzeSource, contentHits, ipHit, SCRIPT_RULES };
