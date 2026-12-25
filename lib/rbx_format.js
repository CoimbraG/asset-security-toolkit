// Offline reader for Roblox model/place files (.rbxm/.rbxl binary, .rbxmx/.rbxlx XML).
// Extracts script sources and asset references without loading or executing anything.
const zlib = require("zlib");

const SCRIPT_CLASSES = new Set(["Script", "LocalScript", "ModuleScript", "CoreScript"]);
const BINARY_MAGIC = Buffer.from("<roblox!");
const ZSTD_MAGIC = 0xfd2fb528;
const MAX_CHUNK = 1 << 30; // refuses decompression bombs
const ASSET_REF = /(?:rbxassetid:\/\/|roblox\.com\/asset\/?\?id=)(\d+)/gi;

function lz4Block(src, outLen) {
  const dst = Buffer.allocUnsafe(outLen);
  let i = 0, o = 0;
  while (i < src.length) {
    const token = src[i++];
    let literal = token >> 4;
    if (literal === 15) { let b; do { b = src[i++]; literal += b; } while (b === 255); }
    src.copy(dst, o, i, i + literal);
    i += literal; o += literal;
    if (i >= src.length) break;
    const offset = src[i] | (src[i + 1] << 8);
    i += 2;
    if (offset === 0 || offset > o) throw new Error("LZ4 offset inválido");
    let match = token & 15;
    if (match === 15) { let b; do { b = src[i++]; match += b; } while (b === 255); }
    match += 4;
    for (let m = o - offset, end = o + match; o < end;) dst[o++] = dst[m++];
  }
  if (o !== outLen) throw new Error(`LZ4 tamanho ${o} != ${outLen}`);
  return dst;
}

function readChunks(buf) {
  const chunks = [];
  let pos = 32;
  while (pos + 16 <= buf.length) {
    const name = buf.toString("latin1", pos, pos + 4).replace(/\0/g, "");
    const compressed = buf.readUInt32LE(pos + 4);
    const size = buf.readUInt32LE(pos + 8);
    pos += 16;
    const raw = buf.subarray(pos, pos + (compressed || size));
    pos += compressed || size;
    let data = raw;
    if (size > MAX_CHUNK) throw new Error(`chunk ${name} declara ${size} bytes`);
    if (compressed) {
      data = raw.length >= 4 && raw.readUInt32LE(0) === ZSTD_MAGIC ? zlib.zstdDecompressSync(raw, { maxOutputLength: MAX_CHUNK }) : lz4Block(raw, size);
    }
    chunks.push({ name, data });
    if (name === "END") break;
  }
  return chunks;
}

function readString(data, pos) {
  const len = data.readUInt32LE(pos);
  return [data.toString("utf8", pos + 4, pos + 4 + len), pos + 4 + len];
}

function readStringList(data, pos, count) {
  const out = [];
  for (let i = 0; i < count && pos + 4 <= data.length; i++) {
    let s; [s, pos] = readString(data, pos); out.push(s);
  }
  return out;
}

// Interleaved big-endian int32 arrays with zigzag encoding (INST/PRNT referents).
function readInterleaved(data, pos, count) {
  const out = new Array(count);
  for (let i = 0; i < count; i++) {
    const v = ((data[pos + i] << 24) | (data[pos + count + i] << 16) | (data[pos + 2 * count + i] << 8) | data[pos + 3 * count + i]) >>> 0;
    out[i] = (v >>> 1) ^ -(v & 1);
  }
  return out;
}
const readReferents = (data, pos, count) => { const v = readInterleaved(data, pos, count); for (let i = 1; i < count; i++) v[i] += v[i - 1]; return v; };

// String properties kept per instance for content review (others are only scanned for asset/URL references).
const TEXT_PROPS = new Set(["Name", "Text", "PlaceholderText", "Value", "ToolTip", "Title", "Description", "ContextText", "ActionText", "ObjectText"]);
const SOURCE_TAG = /<ProtectedString\b[^>]*\bSource\b/g;
const URL_RE = /\bhttps?:\/\/[^\s"'<>\\)]{3,200}/gi;

function parseBinary(buf) {
  const declaredClasses = buf.readInt32LE(16);
  const declaredInstances = buf.readInt32LE(20);
  const classes = new Map(); // classId -> { className, count, refs }
  const props = new Map(); // classId -> { prop: values[] }
  const assetIds = new Set();
  const urls = new Set();
  const parentOf = new Map();
  let instances = 0;

  for (const { name, data } of readChunks(buf)) {
    if (name === "INST") {
      const classId = data.readUInt32LE(0);
      const [className, p] = readString(data, 4);
      const count = data.readUInt32LE(p + 1);
      if (data.length < p + 5 + 4 * count) throw new Error(`INST ${className} truncado`);
      const refs = readReferents(data, p + 5, count);
      classes.set(classId, { className, count, refs });
      instances += count;
    } else if (name === "PROP") {
      const classId = data.readUInt32LE(0);
      const [propName, p] = readString(data, 4);
      const type = data[p];
      const cls = classes.get(classId);
      if (!props.has(classId)) props.set(classId, {});
      if (type === 0x01) {
        const values = readStringList(data, p + 1, cls ? cls.count : Infinity);
        if (TEXT_PROPS.has(propName) || propName === "Source" || propName === "LinkedSource") props.get(classId)[propName] = values;
        for (const v of values) {
          for (const m of v.matchAll(ASSET_REF)) assetIds.add(m[1]);
          if (propName !== "Source") for (const m of v.matchAll(URL_RE)) urls.add(m[0]);
        }
      } else if (type === 0x02 && (propName === "Disabled" || propName === "Enabled") && cls) {
        props.get(classId)[propName] = [...data.subarray(p + 1, p + 1 + cls.count)].map(b => b !== 0);
      }
    } else if (name === "PRNT") {
      const count = data.readUInt32LE(1);
      if (data.length < 5 + 8 * count) throw new Error("PRNT truncado");
      const children = readReferents(data, 5, count);
      const parents = readReferents(data, 5 + 4 * count, count);
      for (let i = 0; i < count; i++) parentOf.set(children[i], parents[i]);
    }
  }

  const byRef = new Map(); // ref -> { className, name }
  const texts = [];
  for (const [classId, { className, count, refs }] of classes) {
    const p = props.get(classId) || {};
    for (let i = 0; i < count; i++) {
      byRef.set(refs[i], { className, name: p.Name?.[i] ?? "" });
      for (const k of Object.keys(p)) if (k !== "Name" && TEXT_PROPS.has(k) && p[k][i]) texts.push({ ref: refs[i], prop: k, value: p[k][i] });
    }
  }
  const pathOf = ref => {
    const parts = [];
    for (let r = ref, guard = 0; r !== undefined && r >= 0 && byRef.has(r) && guard < 256; r = parentOf.get(r), guard++) parts.unshift(byRef.get(r).name || `<${byRef.get(r).className}>`);
    return parts.join(".");
  };

  const scripts = [];
  for (const [classId, { className, count, refs }] of classes) {
    if (!SCRIPT_CLASSES.has(className)) continue;
    const p = props.get(classId) || {};
    for (let i = 0; i < count; i++) {
      scripts.push({
        className, name: p.Name?.[i] ?? "", source: p.Source?.[i] ?? "", linkedSource: p.LinkedSource?.[i] ?? "",
        path: refs.length ? pathOf(refs[i]) : "", disabled: p.Disabled ? p.Disabled[i] : p.Enabled ? !p.Enabled[i] : false,
      });
    }
  }
  const classCounts = {};
  for (const { className, count } of classes.values()) classCounts[className] = (classCounts[className] || 0) + count;
  const names = [...props.values()].flatMap(p => p.Name || []);
  return {
    format: "binary",
    classCounts,
    names,
    scripts,
    texts: texts.map(t => ({ path: pathOf(t.ref), prop: t.prop, value: t.value })),
    assetIds: [...assetIds],
    urls: [...urls],
    structure: { declaredClasses, declaredInstances, classes: classes.size, instances, consistent: declaredClasses === classes.size && declaredInstances === instances },
  };
}

const decodeXml = s => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'")
  .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&amp;/g, "&");

// Swaps CDATA sections for markers, so tags written inside a script source cannot break the tag matching.
function protectCdata(text) {
  const sections = [];
  const masked = text.replace(/\0/g, "").replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_, body) => `\0${sections.push(body) - 1}\0`);
  const expand = (s, wrap = body => body) => s.replace(/\0(\d+)\0/g, (_, i) => wrap(sections[i]));
  // Text content: entities are decoded outside CDATA only.
  const textOf = s => s.split(/(\0\d+\0)/).map(part => (part[0] === "\0" ? expand(part) : decodeXml(part))).join("");
  return { masked, expand, textOf };
}

function parseXml(fullText) {
  const { masked, expand, textOf } = protectCdata(fullText);
  const text = masked.replace(/<!--[\s\S]*?-->|<\?[\s\S]*?\?>/g, "");
  const xmlText = textOf;
  const scripts = [], texts = [], stack = [], classCounts = {}, names = [];
  let sourcesRead = 0;
  const tokenRe = /<Item\b[^>]*?\bclass\s*=\s*["']([^"']+)["'][^>]*>\s*(?:<Properties>([\s\S]*?)<\/Properties>)?|<\/Item\s*>/g;
  for (const m of text.matchAll(tokenRe)) {
    if (m[0].startsWith("</")) { stack.pop(); continue; }
    const [, className, propsXml = ""] = m;
    const get = (tag, name) => { const r = propsXml.match(new RegExp(`<${tag}\\b[^>]*?\\bname\\s*=\\s*["']${name}["'][^>]*>([\\s\\S]*?)</${tag}\\s*>`)); return r ? xmlText(r[1].trim()) : ""; };
    const name = get("string", "Name");
    sourcesRead += (propsXml.match(SOURCE_TAG) || []).length;
    stack.push(name || `<${className}>`);
    classCounts[className] = (classCounts[className] || 0) + 1;
    names.push(name);
    const path = stack.join(".");
    for (const prop of ["Text", "PlaceholderText", "Value", "ToolTip", "Title", "Description"]) { const v = get("string", prop); if (v) texts.push({ path, prop, value: v }); }
    if (SCRIPT_CLASSES.has(className)) {
      scripts.push({ className, name, source: get("ProtectedString", "Source"), linkedSource: get("Content", "LinkedSource").replace(/<\/?url>|<null><\/null>/g, ""),
        path, disabled: get("bool", "Disabled") === "true" || get("bool", "Enabled") === "false" });
    }
  }
  const assetIds = [...new Set([...expand(text).matchAll(ASSET_REF)].map(m => m[1]))];
  const withoutSource = expand(text.replace(/<ProtectedString\b[^>]*>[\s\S]*?<\/ProtectedString\s*>/g, ""));
  const urls = [...new Set([...withoutSource.matchAll(URL_RE)].map(m => decodeXml(m[0])))].filter(u => !/roblox\.com\/(?:asset|roblox\.xsd)|www\.w3\.org/.test(u));
  // Items or sources the reader could not match make the file inconsistent instead of silently clean.
  const items = (text.match(/<Item\b/g) || []).length;
  const sources = (text.match(SOURCE_TAG) || []).length;
  return { format: "xml", classCounts, names, scripts, texts, assetIds, urls, structure: { instances: items, consistent: items === names.length && sources === sourcesRead && /<roblox[\s>]/.test(text) && /<\/roblox>\s*$/.test(text) } };
}

function parseRobloxFile(buf) {
  if (buf.subarray(0, 8).equals(BINARY_MAGIC)) return parseBinary(buf);
  const head = buf.toString("utf8", 0, 200);
  if (/<roblox[\s>]/.test(head)) return parseXml(buf.toString("utf8"));
  throw new Error("formato Roblox não reconhecido");
}

module.exports = { parseRobloxFile, lz4Block, protectCdata, SCRIPT_CLASSES };
