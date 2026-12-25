// Library workflow: inventory by hash, cached audit, integrity check and approved copies.
// The library is only read. Everything is written to the state folder or to the approved folder, never inside the library.
const fs = require("fs");
const path = require("path");
const { SCANNER_VERSION, walk, isInside, sha256File, inspectFile } = require("./files");
const { classify } = require("./classify");
const { clip } = require("./inspect");

const TIERS = ["APPROVED", "LIMITED", "QUARANTINED", "UNRESOLVED"];
const readJson = (file, fallback) => {
  if (!fs.existsSync(file)) return fallback;
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) { throw new Error(`${file}: JSON inválido (${e.message})`); }
};
const writeJson = (file, data) => fs.writeFileSync(file, JSON.stringify(data, null, 1) + "\n");
const readJsonl = file => fs.readFileSync(file, "utf8").split("\n").filter(Boolean).map(l => JSON.parse(l));
const writeJsonl = (file, rows) => fs.writeFileSync(file, rows.map(r => JSON.stringify(r) + "\n").join(""));

function assertOutside(library, target, label) {
  // Real paths, so a link or junction cannot point the output back into the library.
  const real = p => { let head = path.resolve(p), tail = ""; while (!fs.existsSync(head)) { tail = path.join(path.basename(head), tail); head = path.dirname(head); } return path.join(fs.realpathSync(head), tail); };
  if (isInside(real(library), real(target))) throw new Error(`${label} não pode ficar dentro da biblioteca: ${target}`);
}

async function scanLibrary(library, state, { blender, modules = {}, log = () => {} } = {}) {
  if (!fs.existsSync(library) || !fs.statSync(library).isDirectory()) throw new Error(`pasta não encontrada: ${library}`);
  assertOutside(library, state, "a pasta de estado");
  const cache = path.join(state, "cache");
  fs.mkdirSync(cache, { recursive: true });
  const reviews = readJson(path.join(state, "reviews.json"), {});
  const firstOf = new Map(), records = [];
  for (const file of walk(library)) {
    const rel = path.relative(library, file).split(path.sep).join("/");
    const sha256 = await sha256File(file);
    // The verdict also depends on the extension, so it is part of the cache key.
    const ext = path.extname(file).slice(1).toLowerCase().replace(/[^a-z0-9]/g, "_");
    const cacheFile = path.join(cache, `${sha256}.${ext}.json`);
    const cached = readJson(cacheFile, null);
    let scan = cached && cached.scanner_version === SCANNER_VERSION && !(blender && cached.scan.kind === "unsupported" && cached.scan.format === "blend") ? cached.scan : null;
    if (!scan) {
      scan = inspectFile(file, { blender });
      fs.writeFileSync(cacheFile, JSON.stringify({ scanner_version: SCANNER_VERSION, scan }));
    }
    const review = reviews[sha256] || null;
    const v = classify(scan, path.basename(file), { modules, review });
    records.push({
      path: rel, bytes: fs.statSync(file).size, sha256, duplicate_of: firstOf.get(sha256) ?? null, format: scan.format, kind: scan.kind, scanner_version: SCANNER_VERSION,
      disposition: v.disposition, overall: v.overall, technical: v.technical, content: v.content, ip: v.ip, account: v.account, coverage: v.coverage, manual_review: !!review,
      findings: (v.findings || []).filter(f => !["CLEAN", "LOW_RISK"].includes(f.severity)).slice(0, 50),
      dependencies: { remote_modules: v.remoteUsed || [], asset_refs: scan.asset_refs || 0, urls: scan.urls_non_script || [], linked_libraries: (scan.libraries || []).map(l => l.filepath), plugin_like: !!scan.plugin_like },
    });
    if (!firstOf.has(sha256)) firstOf.set(sha256, rel);
    if (records.length % 100 === 0) log(`${records.length} arquivos...`);
  }
  writeJsonl(path.join(state, "records.jsonl"), records);
  writeJson(path.join(state, "library.json"), { library: path.resolve(library), scanned_at: new Date().toISOString(), files: records.length });
  fs.writeFileSync(path.join(state, "REPORT.md"), report(records));
  return records;
}

const count = (rows, key) => rows.reduce((o, r) => { o[r[key]] = (o[r[key]] || 0) + 1; return o; }, {});
const reasonsOf = r => ["technical", "content", "account", "ip"].filter(k => r[k].level === r.overall || (k === "ip" && r.disposition === "REVIEW_REQUIRED" && ["HIGH_RISK", "CRITICAL"].includes(r[k].level))).flatMap(k => r[k].reasons);

function report(records) {
  const cell = s => clip(s).replace(/\s+/g, " ").replace(/\|/g, "\\|").replace(/[`<>]/g, "'");
  const by = count(records, "disposition");
  const section = (title, rows) => (rows.length ? `\n## ${title} (${rows.length})\n\n| Arquivo | Nível | Motivo |\n|---|---|---|\n${rows.map(r => `| ${cell(r.path)} | ${r.overall} | ${cell(reasonsOf(r)[0] || "")} |`).join("\n")}\n` : "");
  return `# Relatório de auditoria

${records.length} arquivos · ${records.filter(r => r.duplicate_of).length} duplicatas exatas · ${records.reduce((n, r) => n + r.bytes, 0)} bytes

| Resultado | Arquivos |
|---|---|
${["QUARANTINE", "REVIEW_REQUIRED", "UNSCANNED", "APPROVED"].map(k => `| ${k} | ${by[k] || 0} |`).join("\n")}

A análise é estática e por regras: APPROVED quer dizer que nenhum padrão conhecido foi encontrado, não que o arquivo é seguro.
${section("Quarentena", records.filter(r => r.disposition === "QUARANTINE"))}${section("Revisão humana", records.filter(r => r.disposition === "REVIEW_REQUIRED"))}${section("Parte não analisada", records.filter(r => r.disposition === "UNSCANNED"))}`;
}

function loadState(library, state) {
  const info = readJson(path.join(state, "library.json"), null);
  if (!info) throw new Error("nenhuma auditoria nesta pasta de estado; rode scan primeiro");
  if (path.resolve(info.library) !== path.resolve(library)) throw new Error(`esta pasta de estado é de outra biblioteca: ${info.library}`);
  return readJsonl(path.join(state, "records.jsonl"));
}

async function verifyLibrary(library, state) {
  const known = new Map(loadState(library, state).map(r => [r.path, r.sha256]));
  const result = { ok: 0, changed: [], missing: [], added: [] };
  const seen = new Set();
  for (const file of walk(library)) {
    const rel = path.relative(library, file).split(path.sep).join("/");
    seen.add(rel);
    if (!known.has(rel)) result.added.push(rel);
    else if ((await sha256File(file)) === known.get(rel)) result.ok++;
    else result.changed.push(rel);
  }
  result.missing = [...known.keys()].filter(p => !seen.has(p));
  return result;
}

// APPROVED needs a clean audit, a recorded license with full use, a verified source and no code or host outside Roblox.
function tierOf(rec, license) {
  if (rec.disposition === "QUARANTINE") return { tier: "QUARANTINED", reason: reasonsOf(rec)[0] || "bloqueado pela auditoria" };
  if (rec.disposition !== "APPROVED") return { tier: "UNRESOLVED", reason: reasonsOf(rec)[0] || "revisão humana pendente" };
  const d = rec.dependencies, limits = [];
  const foreign = d.urls.filter(u => { try { return !/(^|\.)(roblox\.com|rbxcdn\.com)$/.test(new URL(u).hostname); } catch { return true; } });
  if (!license?.id) limits.push("licença desconhecida");
  else if (license.usage !== "full") limits.push(`licença ${license.id} com uso limitado (${license.usage || "não informado"})`);
  else if (license.source_verified !== true) limits.push("origem não verificada");
  if (d.remote_modules.length) limits.push(`módulos remotos: ${d.remote_modules.map(m => m.id).join(", ")}`);
  if (foreign.length) limits.push(`URL externa: ${foreign[0]}`);
  if (d.linked_libraries.length) limits.push("bibliotecas .blend vinculadas");
  if (d.plugin_like) limits.push("plugin de Studio: revise o código antes de instalar");
  if (rec.kind === "archive") limits.push("arquivo compactado: use os membros auditados");
  return limits.length ? { tier: "LIMITED", reason: limits.join("; ") } : { tier: "APPROVED", reason: "todas as condições atendidas" };
}

async function approveLibrary(library, state, dest) {
  assertOutside(library, dest, "a pasta aprovada");
  const records = loadState(library, state);
  const reviews = readJson(path.join(state, "reviews.json"), {});
  const registerFile = path.join(dest, "register.json");
  const previous = readJson(registerFile, []);
  fs.mkdirSync(dest, { recursive: true });
  const register = [];
  for (const rec of records) {
    if (rec.scanner_version !== SCANNER_VERSION) throw new Error("auditoria feita por outra versão do scanner; rode scan de novo");
    const license = reviews[rec.sha256]?.license || null;
    const row = { path: rec.path, sha256: rec.sha256, ...tierOf(rec, license), license, asset_refs: rec.dependencies.asset_refs, approved_path: null };
    if (row.tier === "APPROVED") {
      const src = path.join(library, rec.path), out = path.join(dest, "assets", rec.path);
      if (!isInside(path.join(dest, "assets"), out)) throw new Error(`caminho inválido: ${rec.path}`);
      fs.mkdirSync(path.dirname(out), { recursive: true });
      if (fs.existsSync(out) && (await sha256File(out)) !== rec.sha256 && !previous.some(p => p.approved_path === `assets/${rec.path}`)) throw new Error(`arquivo desconhecido no destino: ${out}`);
      fs.copyFileSync(src, out + ".partial");
      if ((await sha256File(out + ".partial")) !== rec.sha256) { fs.rmSync(out + ".partial"); throw new Error(`o arquivo mudou depois da auditoria: ${rec.path}; rode scan de novo`); }
      fs.renameSync(out + ".partial", out);
      row.approved_path = `assets/${rec.path}`;
    }
    register.push(row);
  }
  // Withdraws copies this tool made earlier that no longer qualify. Files it does not recognise are left alone.
  const keep = new Set(register.map(r => r.approved_path).filter(Boolean));
  for (const p of previous) {
    if (!p.approved_path || keep.has(p.approved_path)) continue;
    const old = path.join(dest, p.approved_path);
    if (isInside(path.join(dest, "assets"), old) && fs.existsSync(old) && (await sha256File(old)) === p.sha256) fs.rmSync(old);
  }
  writeJson(registerFile, register);
  return { register, counts: Object.fromEntries(TIERS.map(t => [t, register.filter(r => r.tier === t).length])) };
}

module.exports = { readJson, count, reasonsOf, scanLibrary, verifyLibrary, approveLibrary, tierOf, assertOutside };
