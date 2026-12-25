// Turns the static inspection of one file into verdicts on four separate dimensions:
// technical (malware/backdoor), content (moderation), ip (rights) and account (platform risk).
const { contentHits } = require("./inspect");

const ORDER = ["CLEAN", "LOW_RISK", "UNSCANNED", "UNDETERMINED", "REVIEW_REQUIRED", "HIGH_RISK", "CRITICAL"];
const worst = (...levels) => levels.filter(Boolean).reduce((a, b) => (ORDER.indexOf(b) > ORDER.indexOf(a) ? b : a), "CLEAN");
const DISPOSITION = { CRITICAL: "QUARANTINE", HIGH_RISK: "QUARANTINE", REVIEW_REQUIRED: "REVIEW_REQUIRED", UNDETERMINED: "REVIEW_REQUIRED", UNSCANNED: "UNSCANNED", LOW_RISK: "APPROVED", CLEAN: "APPROVED" };
const CONFIDENCE = { remote_require: "alta", fenv_require_id: "alta", whitespace_hidden_code: "alta", decoded_payload: "alta", obfuscator: "alta", require_computed_id: "alta", require_alias: "média", secret: "média", loadstring: "alta", exfil_url: "alta", exploit_api: "alta", linked_source: "alta", obfuscated_vm: "média", obfuscated_identifiers: "média", hidden_admin: "média", fenv: "média", insert_asset: "média", script_injection: "média", destructive: "média", teleport_hardcoded: "média", hidden_name: "média", long_line: "baixa" };
const CREATOR_STORE_BANNED = new Set(["remote_require", "fenv_require_id", "require_computed_id", "loadstring", "fenv", "insert_asset", "linked_source", "obfuscator", "obfuscated_vm", "obfuscated_identifiers", "whitespace_hidden_code"]);
const LEAK_NAME = /leak|vazad|stolen|roubad/i;

const dim = (level, ...reasons) => ({ level, reasons: reasons.filter(Boolean) });
const merge = (d, level, reason) => { d.level = worst(d.level, level); if (reason && !d.reasons.includes(reason)) d.reasons.push(reason); };

// ---------- Roblox ----------
function classifyRoblox(scan, remote, fileName) {
  const technical = dim("CLEAN"), content = dim("CLEAN"), ip = dim("REVIEW_REQUIRED", "licença desconhecida"), account = dim("CLEAN");
  const findings = [];
  const remoteUsed = new Map();
  const modVerdict = new Map();
  const why = new Map(); // level -> Set(reason) for the technical dimension
  const because = (level, reason) => { if (ORDER.indexOf(level) >= ORDER.indexOf("REVIEW_REQUIRED")) { if (!why.has(level)) why.set(level, new Set()); why.get(level).add(reason); } return level; };
  const sourceLevel = h => {
    if (modVerdict.has(h)) return modVerdict.get(h);
    modVerdict.set(h, "CLEAN"); // cycle guard
    const s = scan.sources[h];
    let lvl = "CLEAN";
    if (s) {
      const rules = new Set(s.findings.map(f => f.rule));
      for (const f of s.findings) {
        let sev = f.sev;
        if (f.rule === "loadstring" && (rules.has("http") || rules.has("exfil_url") || s.findings.some(x => x.rule === "decoded_payload" && x.sev === "CRITICAL"))) sev = "CRITICAL";
        if (["obfuscated_vm", "obfuscated_identifiers"].includes(f.rule) && (s.requires.some(r => r.kind !== "local") || rules.has("fenv") || rules.has("loadstring"))) sev = "CRITICAL";
        if (f.rule === "remote_require") sev = "LOW_RISK"; // replaced by the per-module verdict below
        if (f.rule === "decoded_payload" && sev === "LOW_RISK") continue;
        lvl = worst(lvl, because(sev, `${f.rule}: ${f.detail}`));
      }
      // HTTP in context: Roblox's own domains are expected; other hosts or POSTs to a non-literal URL need review.
      if (rules.has("http") || rules.has("http_send")) {
        const hosts = [...new Set(s.urls.map(u => { try { return new URL(u).hostname; } catch { return null; } }).filter(Boolean))];
        const external = hosts.filter(h => !/(^|\.)(roblox\.com|rbxcdn\.com|robloxlabs\.com)$/.test(h));
        if (external.length) lvl = worst(lvl, because("REVIEW_REQUIRED", `HTTP com domínio externo: ${external.slice(0, 4).join(", ")}`));
        else if (rules.has("http_send") && !hosts.length) lvl = worst(lvl, because("REVIEW_REQUIRED", "envio HTTP (POST) para URL não literal: destino desconhecido"));
      }
      for (const r of s.requires) {
        if (r.kind === "remote") {
          const m = remote[r.id];
          const v = worst(m ? m.verdict : "HIGH_RISK", r.hidden ? "CRITICAL" : null);
          lvl = worst(lvl, because(v, `require(${r.id})${r.hidden ? " escondido" : ""} → ${m ? `"${m.name}" de ${m.creator} (${m.category})` : "módulo não consultado"}`));
        } else if (r.kind === "computed") {
          const m = r.id && remote[r.id];
          lvl = worst(lvl, because("CRITICAL", `require com ID ofuscado${r.id ? ` (decodificado: ${r.id}${m ? ` → "${m.name}" de ${m.creator}, ${m.category}` : ""})` : ""}`));
        } else if (r.kind === "local" && scan.modules[r.name]) {
          for (const mh of scan.modules[r.name]) { const ml = sourceLevel(mh); lvl = worst(lvl, ml); because(ml, `importa o módulo local '${r.name}' (${ml})`); }
        } else lvl = worst(lvl, "LOW_RISK"); // unresolved/variable dependency: never fully CLEAN
      }
    }
    modVerdict.set(h, lvl);
    return lvl;
  };

  for (const inst of scan.instances) {
    const s = scan.sources[inst.h] || { findings: [], requires: [] };
    let lvl = sourceLevel(inst.h);
    for (const e of inst.extra) lvl = worst(lvl, e.sev);
    const hasRemote = s.requires.some(r => r.kind !== "local" && r.kind !== "variable");
    for (const e of inst.extra) because(e.sev, `${e.rule}: ${e.detail} (${inst.path})`);
    if (hasRemote && (inst.disguise || inst.extra.some(e => e.rule === "hidden_name") || s.findings.some(f => f.rule === "whitespace_hidden_code"))) lvl = worst(lvl, because("CRITICAL", `script camuflado ('${inst.name}') carregando código remoto`));
    technical.level = worst(technical.level, lvl);
    for (const r of s.requires) if (r.id && (r.kind === "remote" || r.kind === "computed")) remoteUsed.set(r.id, (remoteUsed.get(r.id) || 0) + 1);
    for (const f of [...s.findings, ...inst.extra]) {
      if (f.rule === "decoded_payload" && f.sev === "LOW_RISK") continue;
      let sev = f.sev;
      if (f.rule === "remote_require") { const id = (f.snippet.match(/\d{6,}/) || [])[0]; sev = remote[id]?.verdict || "HIGH_RISK"; }
      findings.push({
        script_path: inst.path, class: inst.cls, disabled: inst.disabled, rule: f.rule, severity: sev, confidence: CONFIDENCE[f.rule] || "alta",
        lines: f.line ? `${f.line}-${f.end || f.line}` : "propriedade", behavior: f.detail, evidence: f.decoded ? `${f.snippet} ⇒ decodificado: ${f.decoded}` : f.snippet,
        verification: f.rule === "remote_require" ? "estática + metadados do módulo na Roblox" : "estática automática", script_level: lvl,
      });
      if (CREATOR_STORE_BANNED.has(f.rule)) merge(account, "REVIEW_REQUIRED", "padrões proibidos pela Creator Store (require por ID, loadstring, getfenv, ofuscação)");
      if (f.rule === "exploit_api") merge(account, "HIGH_RISK", "depende de executor de exploit (uso viola os Termos/Community Standards)");
      if (f.rule === "exfil_url") merge(account, "HIGH_RISK", "envia/busca dados em webhook/paste externo (coleta de dados fora da plataforma)");
    }
  }
  for (const [id] of remoteUsed) {
    const m = remote[id];
    if (!m || ["deleted_by_moderation", "abuse_tool"].includes(m.category)) merge(account, "HIGH_RISK", "módulo remoto removido pela moderação ou ferramenta de abuso: dá controle do servidor a terceiros");
    else if (m.category === "unknown_publisher") merge(account, "HIGH_RISK", "módulo remoto de publicador desconhecido (backdoor possível; terceiro pode trocar o código)");
  }
  for (const lvl of ORDER.slice().reverse()) for (const r of why.get(lvl) || []) technical.reasons.push(`[${lvl}] ${r}`);
  technical.reasons.splice(15);
  if (scan.plugin_like && findings.some(f => f.rule === "script_injection") && (remoteUsed.size || findings.some(f => ["http", "exfil_url", "insert_asset"].includes(f.rule)))) merge(account, "HIGH_RISK", "plugin que injeta scripts e acessa código/rede externos");
  if (scan.scripts_total) account.level = worst(account.level, "LOW_RISK");
  if (!scan.structure?.consistent) merge(technical, "REVIEW_REQUIRED", "estrutura do arquivo inconsistente (contagens declaradas ≠ lidas)");

  // content
  const sev = { sexual: "REVIEW_REQUIRED", hate_extremism: "REVIEW_REQUIRED", selfharm_sexual_violence: "REVIEW_REQUIRED", drugs: "REVIEW_REQUIRED", profanity: "REVIEW_REQUIRED", off_platform_link: "REVIEW_REQUIRED", violence_game: "LOW_RISK" };
  const contentHits = scan.content.map(c => {
    const inScript = c.where.startsWith("literal em script") || c.where.endsWith("[Name]");
    const level = inScript && ["profanity", "off_platform_link"].includes(c.cat) ? "LOW_RISK" : sev[c.cat];
    merge(content, level, `termos da categoria '${c.cat}'`);
    return { ...c, level };
  });
  if (scan.asset_refs) merge(content, "LOW_RISK", `${scan.asset_refs} mídias remotas referenciadas por ID não inspecionadas (moderadas pela Roblox no upload)`);
  if (scan.ip_names.length) merge(ip, "REVIEW_REQUIRED", `nomes de marcas/franquias: ${scan.ip_names.slice(0, 8).join(", ")}`);
  if (LEAK_NAME.test(fileName)) merge(ip, "HIGH_RISK", "nome indica jogo vazado (conteúdo de terceiros sem autorização)");
  return { technical, content, ip, account, findings, contentHits, remoteUsed: [...remoteUsed].map(([id, n]) => ({ id, uses: n, name: remote[id]?.name ?? "não consultado", creator: remote[id]?.creator ?? null, category: remote[id]?.category ?? "not_looked_up", verdict: remote[id]?.verdict ?? "HIGH_RISK" })) };
}

// ---------- other formats ----------
function classifyImage(scan) {
  const technical = dim(scan.problems.length ? "UNDETERMINED" : "CLEAN", ...scan.problems);
  if (scan.trailing_bytes) merge(technical, ["executável", "zip", "rar", "script/html"].includes(scan.trailing_type) ? "HIGH_RISK" : "LOW_RISK", `${scan.trailing_bytes} bytes anexados após o fim da imagem (${scan.trailing_type})`);
  if (scan.unknown_chunks) merge(technical, "LOW_RISK", `chunks não padrão: ${scan.unknown_chunks.join(", ")}`);
  if (scan.metadata?.text?.some(t => t.has_code)) merge(technical, "REVIEW_REQUIRED", "metadado de texto com aparência de código");
  if (scan.animation_frames) merge(technical, "LOW_RISK", `imagem animada (${scan.animation_frames} quadros; só o primeiro foi revisado)`);
  const exif = scan.metadata?.exif;
  if (exif?.gps) merge(technical, "LOW_RISK", "EXIF com GPS (privacidade)");
  const content = dim("UNSCANNED", "sem revisão visual");
  const ip = dim("REVIEW_REQUIRED", "licença desconhecida");
  const author = [exif?.artist, exif?.copyright, scan.metadata?.xmp?.creator, scan.metadata?.xmp?.rights].filter(Boolean);
  if (author.length) ip.reasons.push(`autoria nos metadados: ${author.join(" / ")}`);
  return { technical, content, ip, account: dim("CLEAN") };
}

function classifyAudio(scan) {
  const technical = dim(scan.problems.length ? "UNDETERMINED" : "CLEAN", ...scan.problems);
  if (scan.trailing_bytes) merge(technical, ["executável", "zip", "rar", "script/html"].includes(scan.trailing_type) ? "HIGH_RISK" : "LOW_RISK", `${scan.trailing_bytes} bytes após o último bloco (${scan.trailing_type})`);
  const content = dim("UNSCANNED", "fala/letra não analisada (sem transcrição local)");
  if (scan.embedded_picture) content.reasons.push("capa embutida não revisada");
  const tagText = Object.values(scan.tags).flat().join(" ");
  const hits = contentHits(tagText);
  if (hits.length) merge(content, "REVIEW_REQUIRED", `tags com termos: ${hits.map(h => h.cat).join(", ")}`);
  const ip = dim("REVIEW_REQUIRED", "música/áudio de terceiros com licença desconhecida");
  if (scan.tags.TPE1 || scan.tags.ARTIST || scan.tags.TCOP) merge(ip, "HIGH_RISK", `tags de artista/copyright: ${[scan.tags.TPE1, scan.tags.ARTIST, scan.tags.TCOP].filter(Boolean).join(" / ")}`);
  return { technical, content, ip, account: dim("CLEAN") };
}

function classifyText(scan, fileName) {
  const technical = dim("CLEAN");
  for (const f of scan.findings) merge(technical, f.rule === "secret" ? "HIGH_RISK" : ["remote_pipe", "process_exec", "dynamic_code", "remote_require", "loadstring"].includes(f.rule) ? "REVIEW_REQUIRED" : "LOW_RISK", `${f.rule}: ${f.detail} (linha ${f.line})`);
  if (/\.(py|sh|bat|ps1|cmd|js|lua|luau)$/i.test(fileName)) merge(technical, "LOW_RISK", "script executável de pacote: nunca executado; revisar antes de rodar");
  const content = dim("CLEAN");
  for (const h of scan.content) merge(content, h.cat === "off_platform_link" ? "LOW_RISK" : "REVIEW_REQUIRED", `termos da categoria '${h.cat}'`);
  if (scan.urls.length) content.reasons.push(`${scan.urls.length} URL(s) no texto`);
  return { technical, content, ip: dim(/licen[cs]e|readme|credits/i.test(fileName) ? "LOW_RISK" : "REVIEW_REQUIRED", /licen[cs]e|readme|credits/i.test(fileName) ? "arquivo de licença/créditos" : "licença desconhecida"), account: dim(technical.level === "HIGH_RISK" ? "HIGH_RISK" : "CLEAN") };
}

function classifyBlend(scan) {
  if (scan.error) return { technical: dim("UNDETERMINED", scan.error), content: dim("UNSCANNED", "não aberto"), ip: dim("REVIEW_REQUIRED", "licença desconhecida"), account: dim("UNSCANNED") };
  const technical = dim("CLEAN");
  for (const t of scan.texts) {
    if (t.registers_on_load) merge(technical, "HIGH_RISK", `texto '${t.name}' marcado para rodar ao abrir (Register)`);
    for (const f of t.scan.findings) merge(technical, ["process_exec", "dynamic_code", "network", "file_delete"].includes(f.rule) ? "HIGH_RISK" : "REVIEW_REQUIRED", `script '${t.name}' linha ${f.line}: ${f.detail}`);
    if (!t.scan.findings.length) merge(technical, "LOW_RISK", `script Python '${t.name}' (${t.lines} linhas) sem chamadas perigosas; não executado`);
  }
  // Blender's simple-expression evaluator handles arithmetic and math functions without Python; anything else needs Python.
  const needsPython = e => /bpy|__|import|lambda|\[|["']|\.[A-Za-z_]|\b(?!(?:sin|cos|tan|asin|acos|atan|atan2|floor|ceil|trunc|fmod|abs|sqrt|min|max|pow|log|radians|degrees|int|round|clamp|lerp|smoothstep|var|frame|pi|True|False|and|or|not|if|else)\b)[A-Za-z_]\w*\s*\(/.test(e);
  const pyDrivers = scan.scripted_drivers.filter(d => needsPython(d.expression));
  for (const d of pyDrivers) merge(technical, "REVIEW_REQUIRED", `driver com expressão Python em ${d.owner}: ${d.expression}`);
  if (scan.scripted_drivers.length > pyDrivers.length) merge(technical, "LOW_RISK", `${scan.scripted_drivers.length - pyDrivers.length} drivers com expressões matemáticas simples (sem Python)`);
  if (scan.libraries.length) merge(technical, "REVIEW_REQUIRED", `bibliotecas .blend vinculadas: ${scan.libraries.map(l => l.filepath).join(", ")}`);
  const external = scan.images.filter(i => i.source === "FILE" && !i.packed && i.filepath);
  if (external.length) merge(technical, "LOW_RISK", `${external.length} textura(s) externa(s) ausente(s) (caminhos relativos ao autor original)`);
  if (scan.hidden_objects.length) technical.reasons.push(`${scan.hidden_objects.length} objeto(s) ocultos`);
  const packed = scan.images.filter(i => i.packed);
  const content = dim(scan.meshes || packed.length ? "UNSCANNED" : "LOW_RISK", scan.meshes || packed.length ? "aguardando revisão visual" : "sem malhas nem imagens");
  if (packed.length) merge(content, "UNSCANNED", `${packed.length} imagem(ns) empacotada(s) não revisadas`);
  return { technical, content, ip: dim("REVIEW_REQUIRED", "licença desconhecida"), account: dim(["HIGH_RISK", "CRITICAL"].includes(technical.level) ? "HIGH_RISK" : "LOW_RISK") };
}

function classifyArchive(scan) {
  const technical = dim(scan.problems.length ? "HIGH_RISK" : "CLEAN", ...scan.problems);
  if (scan.nested_archives.length) merge(technical, "REVIEW_REQUIRED", `arquivos compactados aninhados: ${scan.nested_archives.join(", ")}`);
  if (scan.executable_like.length) merge(technical, "LOW_RISK", `${scan.executable_like.length} script(s)/executável(is) dentro (nunca executados)`);
  return { technical, content: dim("UNSCANNED", "membros não auditados: extraia numa pasta separada e audite a pasta"), ip: dim("REVIEW_REQUIRED", "ver licença do pacote"), account: dim("CLEAN") };
}

function classifyScan(scan, fileName, remote) {
  switch (scan.kind) {
    case "roblox": return classifyRoblox(scan, remote, fileName);
    case "image": return classifyImage(scan);
    case "audio": return classifyAudio(scan);
    case "text": return classifyText(scan, fileName);
    case "blend": return classifyBlend(scan);
    case "archive": return classifyArchive(scan);
    case "executable": return { technical: dim("CRITICAL", scan.disguised ? `executável nativo com extensão ${scan.extension || "ausente"}` : "executável nativo"), content: dim("UNSCANNED"), ip: dim("REVIEW_REQUIRED", "licença desconhecida"), account: dim("HIGH_RISK") };
    case "error": return { technical: dim("UNDETERMINED", scan.error), content: dim("UNSCANNED", "ilegível"), ip: dim("REVIEW_REQUIRED", "licença desconhecida"), account: dim("UNSCANNED") };
    default: return { technical: dim("UNSCANNED", ...(scan.problems || [])), content: dim("UNSCANNED"), ip: dim("REVIEW_REQUIRED"), account: dim("UNSCANNED") };
  }
}

function coverageOf(scan) {
  switch (scan.kind) {
    case "roblox": return { scope: `${scan.scripts_total} scripts (${scan.scripts_unique_sources} códigos únicos, ${scan.script_lines} linhas) lidos por completo; ${scan.instances_total} instâncias; nomes e textos de UI`, gaps: ["mídias remotas referenciadas por ID", "módulos remotos (só metadados)", "comportamento em execução"] };
    case "image": return { scope: "assinatura, estrutura, CRC/segmentos, metadados, dados anexados", gaps: ["o que a imagem mostra (depende de revisão visual)"] };
    case "audio": return { scope: "assinatura, estrutura, tags", gaps: ["conteúdo falado/letra", "capa embutida"] };
    case "text": return { scope: "texto completo, URLs, segredos, chamadas perigosas", gaps: [] };
    case "blend": return { scope: "datablocks, scripts embutidos (estático), drivers, bibliotecas, imagens, objetos ocultos", gaps: ["materiais procedurais não avaliados visualmente", "animações não reproduzidas"] };
    case "archive": return { scope: "listagem, limites de extração, traversal, links, aninhamento", gaps: ["conteúdo dos membros"] };
    default: return { scope: "nenhum", gaps: ["arquivo ilegível ou sem inspetor"] };
  }
}

// reviews: { "<sha256>": { technical|content|ip|account: { level, note }, license: {...} } }
function classify(scan, fileName, { modules = {}, review = null } = {}) {
  const c = classifyScan(scan, fileName, modules);
  if (scan.mismatch) merge(c.technical, "REVIEW_REQUIRED", scan.mismatch);
  for (const k of ["technical", "content", "ip", "account"]) {
    if (!review?.[k]) continue;
    if (!ORDER.includes(review[k].level)) throw new Error(`revisão com nível inválido em ${k}: ${review[k].level}`);
    c[k] = { level: review[k].level, reasons: [`revisão manual: ${review[k].note || "sem nota"}`, ...c[k].reasons.map(r => `(automático) ${r}`)] };
  }
  const overall = worst(c.technical.level, c.content.level, c.account.level);
  // Rights stay a separate gate, but a high IP risk keeps the file out of the approved area.
  const disposition = DISPOSITION[overall] === "APPROVED" && ORDER.indexOf(c.ip.level) >= ORDER.indexOf("HIGH_RISK") ? "REVIEW_REQUIRED" : DISPOSITION[overall];
  return { ...c, overall, disposition, coverage: coverageOf(scan) };
}

module.exports = { classify, classifyRoblox, worst, ORDER };
