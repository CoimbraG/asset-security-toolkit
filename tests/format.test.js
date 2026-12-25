const test = require("node:test");
const assert = require("node:assert");
const { parseRobloxFile, lz4Block } = require("../lib/rbx_format");
const { inspectRoblox } = require("../lib/inspect");
const { classify } = require("../lib/classify");
const { binaryScript, xmlItem, xmlModel, chunk, u32, str } = require("./helpers");

const level = (buf, modules) => classify(inspectRoblox(buf), "m.rbxmx", { modules }).technical.level;

test("lz4: literais, match sobreposto e offset inválido", () => {
  assert.strictEqual(lz4Block(Buffer.from([0x50, ...Buffer.from("hello")]), 5).toString(), "hello");
  assert.strictEqual(lz4Block(Buffer.from([0x32, 0x61, 0x62, 0x63, 0x03, 0x00]), 9).toString(), "abcabcabc");
  assert.throws(() => lz4Block(Buffer.from([0x10, 0x61, 0x09, 0x00]), 5), /offset/);
});

test("binário e XML: script, código e caminho", () => {
  assert.deepStrictEqual(parseRobloxFile(binaryScript("print(1)")).scripts.map(s => [s.path, s.source]), [["Welding", "print(1)"]]);
  const p = parseRobloxFile(Buffer.from('<roblox version="4"><Item class="Script" referent="A"><Properties><string name="Name">A &amp; B</string><ProtectedString name="Source">if a &lt; b then end</ProtectedString></Properties></Item></roblox>'));
  assert.deepStrictEqual(p.scripts.map(s => [s.name, s.source]), [["A & B", "if a < b then end"]]);
  assert.throws(() => parseRobloxFile(Buffer.from("PK\x03\x04")), /não reconhecido/);
});

test("tags dentro do código não cortam a leitura do script", () => {
  for (const tag of ["</Properties>", "</ProtectedString>", "</Item>", '<Item class="Part">']) {
    const p = parseRobloxFile(xmlModel(xmlItem("Script", "S", `--${tag}\nrequire(1234567)`)));
    assert.deepStrictEqual([p.scripts.length, p.scripts[0].source.split("\n")[1], p.structure.consistent], [1, "require(1234567)", true], tag);
  }
});

test("XML escrito de outro jeito é lido ou vai para revisão, nunca passa como limpo", () => {
  const bad = "<ProtectedString name='Source'><![CDATA[require(1234567)()]]></ProtectedString>";
  const wrap = s => Buffer.from(`<roblox version="4">${s}</roblox>`);
  const risky = ["HIGH_RISK", "CRITICAL", "REVIEW_REQUIRED"];
  for (const xml of [
    `<Item referent="A" class='Script'><Properties>${bad}</Properties></Item>`,
    `<Item class="Script"><!-- x --><Properties>${bad}</Properties></Item>`,
    `<Item class="Script">x<Properties>${bad}</Properties></Item>`,
    `<Item name=">" class="Script"><Properties>${bad}</Properties></Item>`,
  ]) assert.ok(risky.includes(level(wrap(xml))), xml);
});

test("contagens falsas e bomba de descompressão são recusadas sem travar", () => {
  const head = binaryScript("x").subarray(0, 32);
  assert.throws(() => parseRobloxFile(Buffer.concat([head, chunk("INST", Buffer.concat([u32(0), str("Part"), Buffer.from([0]), u32(0xffffffff)]))])), /truncado/);
  const bomb = Buffer.alloc(20); bomb.write("PROP"); bomb.writeUInt32LE(4, 4); bomb.writeUInt32LE(0xfffffff0, 8);
  assert.throws(() => parseRobloxFile(Buffer.concat([head, bomb])), /declara/);
});

test("módulo remoto: desconhecido bloqueia, conhecido segue o veredito informado", () => {
  const model = xmlModel(xmlItem("Script", "Main", "require(1234567)"));
  assert.strictEqual(level(model), "HIGH_RISK");
  assert.strictEqual(level(model, { 1234567: { verdict: "LOW_RISK", name: "Lib", creator: "Eu", category: "known" } }), "LOW_RISK");
  assert.strictEqual(level(xmlModel(xmlItem("Script", "Fix", "require(1234567)"))), "CRITICAL", "nome de disfarce");
});

test("código comum não é bloqueado", () => {
  assert.strictEqual(level(xmlModel(xmlItem("Script", "Main", 'local U = require(script.Parent.Util)\ngame:GetService("Players").PlayerAdded:Connect(print)'))), "LOW_RISK");
});
