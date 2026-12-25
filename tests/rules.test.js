const test = require("node:test");
const assert = require("node:assert");
const zlib = require("zlib");
const { analyzeSource, contentHits, inspectImage, inspectRoblox, inspectLuau } = require("../lib/inspect");
const { parseRobloxFile } = require("../lib/rbx_format");

const rules = src => analyzeSource(src).findings.map(f => [f.rule, f.sev]);

test("código escondido com espaços: perigoso vira CRITICAL, inofensivo vira REVIEW", () => {
  assert.deepStrictEqual(rules(" ".repeat(300) + "require(1234567)()").find(r => r[0] === "whitespace_hidden_code"), ["whitespace_hidden_code", "CRITICAL"]);
  assert.deepStrictEqual(rules(" ".repeat(300) + "warn('feito por x')"), [["whitespace_hidden_code", "REVIEW_REQUIRED"]]);
});

test("require escondido via getfenv e escapes é decodificado com o ID", () => {
  const a = analyzeSource("getfenv()['\\114\\101\\113\\117\\105\\114\\101'](7654321)");
  assert.ok(a.findings.some(f => f.rule === "fenv_require_id" && f.sev === "CRITICAL"));
  assert.ok(a.findings.some(f => f.rule === "decoded_payload" && f.decoded === "require"));
  assert.deepStrictEqual(a.requires.map(r => [r.kind, r.id]), [["remote", "7654321"]]);
  const b = analyzeSource("require(tonumber('\\x31\\x32\\x33\\x34\\x35\\x36\\x37\\x38\\x39\\x30'))");
  assert.deepStrictEqual(b.requires.map(r => [r.kind, r.id]), [["computed", "1234567890"]]);
  assert.ok(analyzeSource('local k = ("eriuqer"):reverse()').findings.some(f => f.decoded === "require"));
});

test("require local por concatenação de nome não é tratado como ID ofuscado", () => {
  const a = analyzeSource('local m = require(game.ReplicatedStorage["Mod" .. name])\nlocal u = require(script.Parent.Util)');
  assert.deepStrictEqual(a.requires.map(r => r.kind), ["variable", "local"]);
  assert.ok(!a.findings.some(f => f.sev === "CRITICAL"));
});

test("admin escondido: só checagem de identidade de jogador, não de nome de peça", () => {
  assert.ok(rules("if plr.UserId == 12345678 then require(1) end").some(r => r[0] === "hidden_admin"));
  assert.ok(!rules('if hit.Name == "Head" then hit:Destroy() end').some(r => r[0] === "hidden_admin"));
});

test("API de executor de exploit é HIGH_RISK", () => {
  assert.ok(rules("writefile('x.txt', data)").some(r => r[0] === "exploit_api" && r[1] === "HIGH_RISK"));
});

test("termos de conteúdo: dados codificados e números não geram alerta", () => {
  assert.deepStrictEqual(contentHits("1488"), []);
  assert.deepStrictEqual(contentHits("KYS-!z!3O$JzAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), []);
  assert.deepStrictEqual(contentHits("en retard"), []);
  assert.strictEqual(contentHits("visite discord.gg/abcdef")[0].cat, "off_platform_link");
  assert.ok(!JSON.stringify(contentHits("visite discord.gg/abcdef")).includes("discord"), "termo não é reproduzido, só o hash");
});

function png(extra = Buffer.alloc(0), breakCrc = false) {
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const crc = Buffer.alloc(4); crc.writeUInt32BE((zlib.crc32(Buffer.concat([Buffer.from(type), data])) ^ (breakCrc && type === "IDAT" ? 1 : 0)) >>> 0);
    return Buffer.concat([len, Buffer.from(type), data, crc]);
  };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(1, 0); ihdr.writeUInt32BE(1, 4); ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", ihdr), chunk("IDAT", zlib.deflateSync(Buffer.alloc(5))), chunk("IEND", Buffer.alloc(0)), extra]);
}

test("imagem: PNG válido, dados anexados e CRC inválido", () => {
  const ok = inspectImage(png(), "png");
  assert.deepStrictEqual([ok.width, ok.height, ok.alpha, ok.problems.length, ok.trailing_bytes], [1, 1, true, 0, undefined]);
  const zip = inspectImage(png(Buffer.from("PK\x03\x04payload")), "png");
  assert.deepStrictEqual([zip.trailing_bytes, zip.trailing_type], [11, "zip"]);
  assert.match(inspectImage(png(Buffer.alloc(0), true), "png").problems[0], /CRC/);
});

test("parser: caminho completo e script desativado no XML", () => {
  const xml = Buffer.from(`<roblox version="4"><Item class="Model" referent="A"><Properties><string name="Name">Tree</string></Properties>
<Item class="Part" referent="B"><Properties><string name="Name">Trunk</string></Properties>
<Item class="Script" referent="C"><Properties><string name="Name">Fix</string><bool name="Disabled">true</bool><ProtectedString name="Source"><![CDATA[${" ".repeat(200)}require(1234567)()]]></ProtectedString></Properties></Item>
</Item></Item></roblox>`);
  const p = parseRobloxFile(xml);
  assert.deepStrictEqual([p.scripts[0].path, p.scripts[0].disabled], ["Tree.Trunk.Fix", true]);
  const r = inspectRoblox(xml);
  assert.strictEqual(r.instances[0].disguise, true, "nome 'Fix' é camuflagem típica");
  assert.ok(Object.values(r.sources)[0].findings.some(f => f.rule === "whitespace_hidden_code" && f.sev === "CRITICAL"));
});

test("jeitos de esconder o require da análise linha a linha", () => {
  const ids = src => analyzeSource(src).requires.map(r => r.id).filter(Boolean);
  assert.deepStrictEqual(ids("--[[ tema ]] require(1234567)"), ["1234567"], "comentário fechado antes do código");
  assert.deepStrictEqual(ids("require(\n  1234567\n)"), ["1234567"], "chamada em várias linhas");
  assert.deepStrictEqual(ids("require(--[[ x ]] 1234567)"), ["1234567"], "comentário dentro da chamada");
  assert.ok(rules("local r = require\nr(1234567)").some(r => r[0] === "require_alias"));
  assert.ok(!rules("local r = require(script.Util)").some(r => r[0] === "require_alias"));
  assert.deepStrictEqual(ids("-- require(1234567)"), [], "comentário comum não conta");
});

test("credencial no código é apontada sem ser reproduzida", () => {
  const fake = "AKIA" + "Z".repeat(16);
  const f = analyzeSource(`local key = "${fake}"`).findings.find(x => x.rule === "secret");
  assert.strictEqual(f.sev, "HIGH_RISK");
  assert.ok(!JSON.stringify(f).includes(fake));
  assert.ok(rules(`local u = "https://example.com/?key=${fake}"`).some(r => r[0] === "secret"));
  assert.deepStrictEqual(rules(`-- ${"Ab9".repeat(30)}${fake}${"x/9".repeat(30)}`), [], "coincidência dentro de dados codificados");
});

test("arquivo .luau solto usa as mesmas regras", () => {
  const r = inspectLuau(Buffer.from("require(1234567)"), "Loader.server.luau");
  assert.deepStrictEqual([r.instances[0].cls, r.instances[0].name], ["Script", "Loader"]);
});
