// Minimal in-memory Roblox files, so no third-party asset is needed.
const str = s => { const b = Buffer.from(s, "utf8"); const l = Buffer.alloc(4); l.writeUInt32LE(b.length); return Buffer.concat([l, b]); };
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const chunk = (name, data) => { const h = Buffer.alloc(16); h.write(name, 0, "latin1"); h.writeUInt32LE(data.length, 8); return Buffer.concat([h, data]); };

function binaryScript(source, name = "Welding") {
  const header = Buffer.alloc(32);
  header.write("<roblox!", 0, "latin1");
  Buffer.from([0x89, 0xff, 0x0d, 0x0a, 0x1a, 0x0a]).copy(header, 8);
  header.writeInt32LE(1, 16); header.writeInt32LE(1, 20);
  return Buffer.concat([header,
    chunk("INST", Buffer.concat([u32(0), str("Script"), Buffer.from([0]), u32(1), u32(0)])),
    chunk("PROP", Buffer.concat([u32(0), str("Name"), Buffer.from([1]), str(name)])),
    chunk("PROP", Buffer.concat([u32(0), str("Source"), Buffer.from([1]), str(source)])),
    chunk("PRNT", Buffer.concat([Buffer.from([0]), u32(1), u32(0), Buffer.from([0, 0, 0, 1])])),
    chunk("END", Buffer.from("</roblox>"))]);
}

const xmlItem = (cls, name, source) => `<Item class="${cls}" referent="R"><Properties><string name="Name">${name}</string><ProtectedString name="Source"><![CDATA[${source}]]></ProtectedString></Properties></Item>`;
const xmlModel = (...items) => Buffer.from(`<roblox version="4">${items.join("\n")}</roblox>`);

function zipOf(entries) {
  const files = [], dir = [];
  let offset = 0;
  for (const [name, { size = 0, flags = 0, attrs = 0 } = {}] of entries) {
    const n = Buffer.from(name), local = Buffer.alloc(30 + n.length), c = Buffer.alloc(46 + n.length);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(n.length, 26); n.copy(local, 30);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(flags, 8); c.writeUInt32LE(size, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(attrs, 38); c.writeUInt32LE(offset, 42); n.copy(c, 46);
    files.push(local); dir.push(c); offset += local.length;
  }
  const cd = Buffer.concat(dir), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...files, cd, end]);
}

module.exports = { binaryScript, xmlItem, xmlModel, zipOf, chunk, u32, str };
