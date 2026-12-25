const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const { sniff, inspectZip, inspectFile } = require("../lib/files");
const { scanLibrary, verifyLibrary, approveLibrary, tierOf } = require("../lib/library");
const { binaryScript, xmlItem, xmlModel, zipOf } = require("./helpers");

const CLI = path.join(__dirname, "..", "bin", "asset-security.js");
const cli = (...args) => { const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" }); return { code: r.status, out: r.stdout + r.stderr }; };

function setup(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ast-test-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const lib = path.join(dir, "lib"), state = path.join(dir, "state");
  fs.mkdirSync(path.join(lib, "sub"), { recursive: true });
  const put = (name, data) => fs.writeFileSync(path.join(lib, name), data);
  put("good.rbxmx", xmlModel(xmlItem("Script", "Main", "print(1)")));
  put("sub/copy.rbxmx", xmlModel(xmlItem("Script", "Main", "print(1)")));
  put("bad.rbxm", binaryScript(" ".repeat(300) + "require(1234567)()"));
  put("map.rbxl", "MZ\x90\x00fake");
  return { dir, lib, state, put };
}

test("formato pelo conteúdo, não pela extensão", t => {
  const { lib, put } = setup(t);
  assert.strictEqual(sniff(path.join(lib, "map.rbxl")), "executable");
  put("comment.rbxlx", '<!-- Saved --><roblox version="4"></roblox>');
  assert.strictEqual(sniff(path.join(lib, "comment.rbxlx")), "roblox");
  put("fake.png", "not an image");
  assert.match(inspectFile(path.join(lib, "fake.png")).mismatch, /não corresponde/);
  put("empty.rbxm", "");
  assert.strictEqual(sniff(path.join(lib, "empty.rbxm")), "empty");
});

test("zip: traversal, link, senha e bomba", () => {
  const problems = entries => inspectZip(zipOf(entries)).problems.join();
  assert.strictEqual(problems([["a/b.txt"]]), "");
  assert.match(problems([["../x.txt"]]), /traversal/);
  assert.match(problems([["C:\\x.txt"]]), /traversal/);
  assert.match(problems([["l", { attrs: 0xa1ff0000 }]]), /link/);
  assert.match(problems([["s", { flags: 1 }]]), /senha/);
  assert.match(problems([["big", { size: 50000000 }]]), /bomba/);
  assert.strictEqual(inspectZip(Buffer.from("PK\x03\x04")).kind, "error");
});

test("scan, revisão, aprovação, retirada e verify", async t => {
  const { dir, lib, state, put } = setup(t);
  const by = async () => Object.fromEntries((await scanLibrary(lib, state)).map(r => [r.path, r]));
  let r = await by();
  assert.deepStrictEqual(Object.fromEntries(Object.entries(r).map(([k, v]) => [k, v.disposition])), { "good.rbxmx": "APPROVED", "sub/copy.rbxmx": "APPROVED", "bad.rbxm": "QUARANTINE", "map.rbxl": "QUARANTINE" });
  assert.strictEqual(r["sub/copy.rbxmx"].duplicate_of, "good.rbxmx");
  assert.match(fs.readFileSync(path.join(state, "REPORT.md"), "utf8"), /Quarentena \(2\)/);

  const dest = path.join(dir, "approved"), copy = path.join(dest, "assets", "good.rbxmx");
  assert.strictEqual((await approveLibrary(lib, state, dest)).counts.LIMITED, 2, "sem licença nada é aprovado");
  const reviews = path.join(state, "reviews.json");
  const license = { id: "MIT", usage: "full", source_verified: true };
  fs.writeFileSync(reviews, JSON.stringify({ [r["good.rbxmx"].sha256]: { license }, [r["bad.rbxm"].sha256]: { license } }));
  assert.deepStrictEqual((await approveLibrary(lib, state, dest)).counts, { APPROVED: 2, LIMITED: 0, QUARANTINED: 2, UNRESOLVED: 0 });
  assert.ok(fs.readFileSync(copy).equals(fs.readFileSync(path.join(lib, "good.rbxmx"))));

  assert.deepStrictEqual(await verifyLibrary(lib, state), { ok: 4, changed: [], missing: [], added: [] });
  put("good.rbxmx", "changed"); put("new.txt", "x"); fs.rmSync(path.join(lib, "bad.rbxm"));
  const v = await verifyLibrary(lib, state);
  assert.deepStrictEqual([v.ok, v.changed, v.missing, v.added], [2, ["good.rbxmx"], ["bad.rbxm"], ["new.txt"]]);
  await assert.rejects(approveLibrary(lib, state, dest), /mudou depois da auditoria/);

  fs.writeFileSync(path.join(dest, "assets", "mine.txt"), "x");
  await by();
  await approveLibrary(lib, state, dest);
  assert.deepStrictEqual([fs.existsSync(copy), fs.existsSync(path.join(dest, "assets", "mine.txt"))], [false, true], "retira só a cópia que criou");
});

test("nada é gravado dentro da biblioteca", async t => {
  const { lib, state } = setup(t);
  await assert.rejects(scanLibrary(lib, path.join(lib, "state")), /dentro da biblioteca/);
  await scanLibrary(lib, state);
  await assert.rejects(approveLibrary(lib, state, path.join(lib, "sub")), /dentro da biblioteca/);
});

test("nível de uso: licença, origem e dependências", () => {
  const rec = extra => ({ disposition: "APPROVED", overall: "CLEAN", kind: "roblox", technical: { level: "CLEAN", reasons: [] }, content: { level: "CLEAN", reasons: [] }, account: { level: "CLEAN", reasons: [] }, ip: { level: "REVIEW_REQUIRED", reasons: [] }, dependencies: { remote_modules: [], asset_refs: 3, urls: [], linked_libraries: [], plugin_like: false, ...extra } });
  const full = { id: "MIT", usage: "full", source_verified: true };
  assert.strictEqual(tierOf(rec(), full).tier, "APPROVED");
  for (const [r, l] of [[rec(), null], [rec(), { ...full, usage: "study" }], [rec(), { ...full, source_verified: false }], [rec({ remote_modules: [{ id: "1" }] }), full], [rec({ urls: ["https://example.com/x"] }), full], [rec({ plugin_like: true }), full]]) assert.strictEqual(tierOf(r, l).tier, "LIMITED");
  assert.strictEqual(tierOf({ ...rec(), disposition: "UNSCANNED" }, full).tier, "UNRESOLVED");
});

test("linha de comando: códigos de saída e cópia sanitizada", t => {
  const { dir, lib } = setup(t);
  const bad = path.join(lib, "bad.rbxm"), out = path.join(dir, "clean.rbxm");
  assert.strictEqual(cli("check", path.join(lib, "good.rbxmx")).code, 0);
  assert.strictEqual(cli("check", lib).code, 1);
  assert.strictEqual(cli().code, 2);
  assert.strictEqual(cli("check", path.join(lib, "nope")).code, 2);
  const before = fs.readFileSync(bad);
  assert.strictEqual(cli("sanitize", bad, "--to", bad).code, 2);
  assert.strictEqual(cli("sanitize", bad, "--to", out).code, 0);
  assert.strictEqual(cli("sanitize", bad, "--to", out).code, 2, "não sobrescreve");
  assert.ok(fs.readFileSync(bad).equals(before));
  assert.strictEqual(cli("check", out).code, 0);
  assert.strictEqual(JSON.parse(cli("check", bad, "--json").out)[0].disposition, "QUARANTINE");
});
