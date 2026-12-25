#!/usr/bin/env node
const fs = require("fs");
const path = require("path");
const { parseArgs } = require("util");
const { walk, sniff, auditFile } = require("../lib/files");
const { readJson, count, reasonsOf, scanLibrary, verifyLibrary, approveLibrary } = require("../lib/library");
const { sanitizeFile } = require("../lib/sanitize");
const { clip } = require("../lib/inspect");

const USAGE = `uso: asset-security <comando> [opções]

  check <arquivo|pasta>...              audita e mostra o resultado; não grava nada
  scan <biblioteca>                     inventário por hash + auditoria + relatório
  verify <biblioteca>                   confere se algum arquivo mudou, sumiu ou apareceu
  approve <biblioteca> --to <pasta>     copia só o que passou em tudo e tem licença registrada
  sanitize <arquivo> --to <arquivo>     grava uma cópia sem as linhas maliciosas confirmadas

  --state <pasta>     onde ficam registros e relatório (padrão: .asset-security)
  --modules <json>    veredito de módulos remotos conhecidos, por ID
  --blender <exe>     permite inspecionar .blend (scripts desativados)
  --json              saída do check em JSON
  --strict            check também falha quando há revisão pendente

Saída: 0 = nada bloqueado · 1 = há arquivo bloqueado ou divergente · 2 = erro de uso ou execução`;

const line = s => clip(String(s).replace(/\s+/g, " "));

function check(targets, o, options) {
  const files = targets.flatMap(t => (fs.statSync(t).isDirectory() ? [...walk(t)] : [t]));
  const rows = files.map(file => { const { scan, verdict } = auditFile(file, options); return { path: file, format: scan.format, ...verdict }; });
  if (o.json) console.log(JSON.stringify(rows, null, 1));
  else {
    for (const r of rows) {
      console.log(`${r.disposition.padEnd(15)} ${line(r.path)}`);
      if (r.disposition === "APPROVED") continue;
      for (const reason of reasonsOf(r).slice(0, 4)) console.log(`    ${line(reason)}`);
      const shown = (r.findings || []).filter(f => ["CRITICAL", "HIGH_RISK"].includes(f.severity)).slice(0, 5);
      for (const f of shown) console.log(`    ${line(f.script_path)}:${f.lines.split("-")[0]}  ${line(f.evidence).slice(0, 100)}`);
    }
    console.log(summary(rows));
  }
  const bad = r => r.disposition === "QUARANTINE" || (o.strict && r.disposition !== "APPROVED");
  return rows.some(bad) ? 1 : 0;
}
const summary = rows => `${rows.length} arquivo(s): ` + (Object.entries(count(rows, "disposition")).map(([k, n]) => `${k} ${n}`).join(" · ") || "nada para auditar");

function sanitize(file, to, modules) {
  if (path.resolve(file) === path.resolve(to)) throw new Error("--to precisa ser outro arquivo; o original nunca é alterado");
  if (sniff(file) !== "roblox") throw new Error("sanitize só aceita .rbxm, .rbxl, .rbxmx e .rbxlx");
  const r = sanitizeFile(fs.readFileSync(file), path.basename(file), modules);
  if (!r.ok) {
    console.log("Nada foi gravado. O arquivo não pode ser limpo automaticamente:");
    for (const reason of r.reasons.slice(0, 5)) console.log(`    ${line(reason)}`);
    return 1;
  }
  fs.writeFileSync(to, r.out, { flag: "wx" });
  console.log(`${r.changed} script(s) alterado(s) → ${line(to)}\nReauditoria: ${r.audit.disposition}. Teste no Studio antes de usar: o script pode depender do que foi removido.`);
  return 0;
}

async function main(argv) {
  const { values: o, positionals: [cmd, ...args] } = parseArgs({ args: argv, allowPositionals: true, options: { state: { type: "string", default: ".asset-security" }, to: { type: "string" }, modules: { type: "string" }, blender: { type: "string" }, json: { type: "boolean" }, strict: { type: "boolean" }, help: { type: "boolean", short: "h" } } });
  if (o.help) { console.log(USAGE); return 0; }
  const needsTo = ["approve", "sanitize"].includes(cmd);
  if (!["check", "scan", "verify", "approve", "sanitize"].includes(cmd) || !args.length || (cmd !== "check" && args.length > 1) || (needsTo && !o.to)) { console.error(USAGE); return 2; }
  if (o.modules && !fs.existsSync(o.modules)) throw new Error(`arquivo não encontrado: ${o.modules}`);
  const modules = o.modules ? readJson(o.modules) : {};
  const options = { blender: o.blender, modules };
  if (cmd === "check") return check(args, o, options);
  if (cmd === "sanitize") return sanitize(args[0], o.to, modules);
  if (cmd === "scan") {
    const rows = await scanLibrary(args[0], o.state, { ...options, log: console.log });
    console.log(`${summary(rows)}\nRelatório: ${path.join(o.state, "REPORT.md")}`);
    return rows.some(r => r.disposition === "QUARANTINE") ? 1 : 0;
  }
  if (cmd === "verify") {
    const r = await verifyLibrary(args[0], o.state);
    for (const [label, list] of [["ALTERADO", r.changed], ["SUMIU", r.missing], ["NOVO", r.added]]) for (const p of list) console.log(`${label.padEnd(9)} ${line(p)}`);
    console.log(`iguais ${r.ok} · alterados ${r.changed.length} · sumiram ${r.missing.length} · novos ${r.added.length}`);
    return r.changed.length || r.missing.length ? 1 : 0;
  }
  const { counts } = await approveLibrary(args[0], o.state, o.to);
  console.log(Object.entries(counts).map(([k, n]) => `${k} ${n}`).join(" · ") + `\nRegistro: ${path.join(o.to, "register.json")}`);
  return 0;
}

main(process.argv.slice(2)).then(code => { process.exitCode = code; }, e => { console.error(`erro: ${line(e.message)}`); process.exitCode = 2; });
