// Minimal, browser-safe, zero-dependency YAML parser for pnpm-lock.yaml and Yarn Berry yarn.lock.
// Uses null-prototype objects throughout to prevent prototype pollution from untrusted lockfiles.

const MAX_YAML_LINES = 500_000;
const MAX_YAML_DEPTH = 64;

export class YamlParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'YamlParseError';
  }
}

interface Line {
  indent: number;
  content: string;
  raw: string;
  lineNo: number;
}

/** Strips an unquoted inline comment (`#...` preceded by start-of-line or whitespace). */
function stripInlineComment(line: string): string {
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (quote === "'") {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i++; // escaped single quote
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '\\') {
        i++;
      } else if (ch === '"') {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]!))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}

function unescapeDoubleQuoted(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch !== '\\' || i + 1 >= raw.length) {
      out += ch;
      continue;
    }
    const next = raw[++i]!;
    switch (next) {
      case 'n':
        out += '\n';
        break;
      case 'r':
        out += '\r';
        break;
      case 't':
        out += '\t';
        break;
      case '\\':
        out += '\\';
        break;
      case '"':
        out += '"';
        break;
      case '/':
        out += '/';
        break;
      case '0':
        out += '\0';
        break;
      case 'x': {
        const hex = raw.slice(i + 1, i + 3);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          out += String.fromCharCode(parseInt(hex, 16));
          i += 2;
        } else {
          out += `\\x`;
        }
        break;
      }
      case 'u': {
        const hex = raw.slice(i + 1, i + 5);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
        } else {
          out += `\\u`;
        }
        break;
      }
      default:
        out += next;
        break;
    }
  }
  return out;
}

function parseQuotedKeyOrScalar(text: string): { value: string; rest: string } | undefined {
  const quote = text[0];
  if (quote !== '"' && quote !== "'") return undefined;
  let i = 1;
  while (i < text.length) {
    const ch = text[i]!;
    if (quote === "'") {
      if (ch === "'") {
        if (text[i + 1] === "'") {
          i += 2;
          continue;
        }
        const value = text.slice(1, i).replace(/''/g, "'");
        return { value, rest: text.slice(i + 1) };
      }
      i++;
    } else {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '"') {
        const value = unescapeDoubleQuoted(text.slice(1, i));
        return { value, rest: text.slice(i + 1) };
      }
      i++;
    }
  }
  throw new YamlParseError('Unterminated quoted string in YAML.');
}

/**
 * Finds the key/value separator `:` in a YAML mapping entry: must be outside quotes and
 * flow brackets, and followed by end-of-line or whitespace (so URLs like `https://...`
 * or `npm:@scope/pkg` are not split).
 */
function splitMappingLine(content: string): { key: string; valueRaw: string } | undefined {
  if (!content) return undefined;
  if (content[0] === '"' || content[0] === "'") {
    const parsed = parseQuotedKeyOrScalar(content);
    if (!parsed) return undefined;
    const trimmedRest = parsed.rest.trimStart();
    if (!trimmedRest.startsWith(':')) return undefined;
    const afterColon = trimmedRest.slice(1);
    if (afterColon.length > 0 && !/^\s/.test(afterColon)) return undefined;
    return { key: parsed.value, valueRaw: afterColon.trim() };
  }

  let depth = 0;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < content.length; i++) {
    const ch = content[i]!;
    if (quote === "'") {
      if (ch === "'") {
        if (content[i + 1] === "'") i++;
        else quote = null;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '\\') i++;
      else if (ch === '"') quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === '{' || ch === '[') {
      depth++;
    } else if (ch === '}' || ch === ']') {
      depth = Math.max(0, depth - 1);
    } else if (ch === ':' && depth === 0) {
      const next = content[i + 1];
      if (next === undefined || next === ' ' || next === '\t') {
        const key = content.slice(0, i).trim();
        if (!key) return undefined;
        return { key, valueRaw: content.slice(i + 1).trim() };
      }
    }
  }
  return undefined;
}

function splitFlowItems(inner: string): string[] {
  const items: string[] = [];
  let start = 0;
  let depth = 0;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (quote === "'") {
      if (ch === "'") {
        if (inner[i + 1] === "'") i++;
        else quote = null;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '\\') i++;
      else if (ch === '"') quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') quote = ch;
    else if (ch === '{' || ch === '[') depth++;
    else if (ch === '}' || ch === ']') depth--;
    else if (ch === ',' && depth === 0) {
      const part = inner.slice(start, i).trim();
      if (part) items.push(part);
      start = i + 1;
    }
  }
  const tail = inner.slice(start).trim();
  if (tail) items.push(tail);
  return items;
}

function parseScalar(raw: string, depth: number): unknown {
  if (depth > MAX_YAML_DEPTH) throw new YamlParseError('YAML nesting depth exceeded.');
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (trimmed === '{}') return Object.create(null);
  if (trimmed === '[]') return [];

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const obj: Record<string, unknown> = Object.create(null);
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return obj;
    for (const part of splitFlowItems(inner)) {
      const split = splitMappingLine(part);
      if (!split) throw new YamlParseError(`Invalid flow mapping entry: ${part.slice(0, 60)}`);
      obj[split.key] = parseScalar(split.valueRaw, depth + 1);
    }
    return obj;
  }

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlowItems(inner).map((item) => parseScalar(item, depth + 1));
  }

  if (trimmed[0] === '"' || trimmed[0] === "'") {
    const parsed = parseQuotedKeyOrScalar(trimmed);
    if (parsed && parsed.rest.trim() === '') return parsed.value;
  }

  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed === 'null' || trimmed === '~') return null;
  if (/^-?(?:0|[1-9][0-9]*)$/.test(trimmed)) {
    const n = Number(trimmed);
    if (Number.isSafeInteger(n)) return n;
  }
  return trimmed;
}

function tokenize(text: string): Line[] {
  const cleaned = text.startsWith('\uFEFF') ? text.slice(1) : text;
  const rawLines = cleaned.split(/\r?\n/);
  if (rawLines.length > MAX_YAML_LINES) {
    throw new YamlParseError(`YAML exceeds ${MAX_YAML_LINES} lines.`);
  }
  const lines: Line[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i]!;
    if (!raw.trim()) continue;
    let indent = 0;
    while (indent < raw.length && raw[indent] === ' ') indent++;
    if (raw[indent] === '\t') {
      throw new YamlParseError(`Tab indentation is not allowed in YAML (line ${i + 1}).`);
    }
    const stripped = stripInlineComment(raw.slice(indent));
    if (!stripped) continue;
    if (indent === 0 && (stripped === '---' || stripped === '...')) continue;
    lines.push({ indent, content: stripped, raw, lineNo: i + 1 });
  }
  return lines;
}

/** Strips trailing commas before `}` or `]` outside double-quoted strings (JSON-in-YAML). */
function stripTrailingCommasJson(text: string): string {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < text.length) {
        out += text[++i]!;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ',') {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j]!)) j++;
      if (text[j] === '}' || text[j] === ']') continue;
    }
    out += ch;
  }
  return out;
}

function toNullProtoDeep(val: unknown, depth = 0): unknown {
  if (depth > MAX_YAML_DEPTH) throw new YamlParseError('YAML nesting depth exceeded.');
  if (Array.isArray(val)) return val.map((item) => toNullProtoDeep(item, depth + 1));
  if (val && typeof val === 'object') {
    const out: Record<string, unknown> = Object.create(null);
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      out[k] = toNullProtoDeep(v, depth + 1);
    }
    return out;
  }
  return val;
}

/** Splits a YAML stream into individual document texts on top-level `---` / `...` markers. */
function splitYamlDocuments(text: string): string[] {
  const cleaned = text.startsWith('\uFEFF') ? text.slice(1) : text;
  const rawLines = cleaned.split(/\r?\n/);
  if (rawLines.length > MAX_YAML_LINES) {
    throw new YamlParseError(`YAML exceeds ${MAX_YAML_LINES} lines.`);
  }
  const docs: string[] = [];
  let current: string[] = [];
  for (const line of rawLines) {
    if (line === '---' || /^---\s*(?:#.*)?$/.test(line)) {
      if (current.some((l) => l.trim() && !l.trim().startsWith('#'))) {
        docs.push(current.join('\n'));
      }
      current = [];
      continue;
    }
    if (line === '...' || /^\.\.\.\s*(?:#.*)?$/.test(line)) {
      if (current.some((l) => l.trim() && !l.trim().startsWith('#'))) {
        docs.push(current.join('\n'));
      }
      current = [];
      continue;
    }
    current.push(line);
  }
  if (current.some((l) => l.trim() && !l.trim().startsWith('#'))) {
    docs.push(current.join('\n'));
  }
  return docs;
}

function parseSingleYamlDocument(text: string): unknown {
  const trimmed = text.trim();
  if (!trimmed) return Object.create(null);
  // JSON (including trailing-comma flow YAML emitted by newer pnpm lockfiles) is valid YAML 1.2.
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return toNullProtoDeep(JSON.parse(stripTrailingCommasJson(trimmed)));
    } catch (err) {
      throw new YamlParseError(
        `Invalid JSON-style YAML document (${err instanceof Error ? err.message : 'syntax error'}).`,
      );
    }
  }
  const lines = tokenize(text);
  if (lines.length === 0) return Object.create(null);

  let pos = 0;

  function readBlockScalar(parentIndent: number, indicator: string): string {
    const folded = indicator.startsWith('>');
    const stripTrailing = indicator.endsWith('-');
    const chunks: string[] = [];
    let blockIndent = -1;
    while (pos < lines.length) {
      const line = lines[pos]!;
      if (line.indent <= parentIndent) break;
      if (blockIndent === -1) blockIndent = line.indent;
      chunks.push(line.raw.slice(Math.min(blockIndent, line.raw.length)));
      pos++;
    }
    const joined = folded ? chunks.join(' ') : chunks.join('\n');
    return stripTrailing ? joined : `${joined}\n`;
  }

  function parseBlock(minIndent: number, depth: number): unknown {
    if (depth > MAX_YAML_DEPTH) throw new YamlParseError('YAML nesting depth exceeded.');
    if (pos >= lines.length) return null;
    const first = lines[pos]!;
    if (first.indent < minIndent) return null;

    const blockIndent = first.indent;
    if (first.content === '-' || first.content.startsWith('- ')) {
      return parseSequence(blockIndent, depth);
    }
    if (first.content === '?' || first.content.startsWith('? ') || splitMappingLine(first.content)) {
      return parseMapping(blockIndent, depth);
    }
    pos++;
    return parseScalar(first.content, depth);
  }

  function parseSequence(seqIndent: number, depth: number): unknown[] {
    const result: unknown[] = [];
    while (pos < lines.length) {
      const line = lines[pos]!;
      if (line.indent < seqIndent) break;
      if (line.indent > seqIndent) {
        throw new YamlParseError(`Unexpected indentation at line ${line.lineNo}.`);
      }
      if (line.content !== '-' && !line.content.startsWith('- ')) break;

      const rest = line.content.slice(1).trim();
      pos++;
      if (!rest) {
        if (pos < lines.length && lines[pos]!.indent > seqIndent) {
          result.push(parseBlock(seqIndent + 1, depth + 1));
        } else {
          result.push(null);
        }
        continue;
      }

      const inlineMap = splitMappingLine(rest);
      if (inlineMap) {
        const obj: Record<string, unknown> = Object.create(null);
        const itemIndent = seqIndent + 2;
        if (inlineMap.valueRaw === '|' || inlineMap.valueRaw === '|-' || inlineMap.valueRaw === '>' || inlineMap.valueRaw === '>-') {
          obj[inlineMap.key] = readBlockScalar(itemIndent, inlineMap.valueRaw);
        } else if (inlineMap.valueRaw) {
          obj[inlineMap.key] = parseScalar(inlineMap.valueRaw, depth + 1);
        } else if (pos < lines.length && lines[pos]!.indent > itemIndent) {
          obj[inlineMap.key] = parseBlock(itemIndent + 1, depth + 1);
        } else {
          obj[inlineMap.key] = null;
        }
        if (pos < lines.length && lines[pos]!.indent >= itemIndent) {
          const extra = parseMapping(lines[pos]!.indent, depth + 1);
          Object.assign(obj, extra);
        }
        result.push(obj);
      } else {
        result.push(parseScalar(rest, depth + 1));
      }
    }
    return result;
  }

  function parseMapping(mapIndent: number, depth: number): Record<string, unknown> {
    const result: Record<string, unknown> = Object.create(null);
    while (pos < lines.length) {
      const line = lines[pos]!;
      if (line.indent < mapIndent) break;
      if (line.indent > mapIndent) {
        throw new YamlParseError(`Unexpected indentation at line ${line.lineNo}.`);
      }
      if (line.content === '-' || line.content.startsWith('- ')) break;

      // Explicit YAML mapping key (`? <key>` followed by `: <value>` at the same indent),
      // emitted by js-yaml when keys exceed 1024 characters (e.g. deep pnpm peer suffixes).
      if (line.content === '?' || line.content.startsWith('? ')) {
        let keyRaw = line.content.slice(1).trim();
        pos++;
        while (pos < lines.length && lines[pos]!.indent > mapIndent) {
          keyRaw = keyRaw ? `${keyRaw} ${lines[pos]!.content}` : lines[pos]!.content;
          pos++;
        }
        const keyScalar = parseScalar(keyRaw, depth + 1);
        const key = typeof keyScalar === 'string' ? keyScalar : String(keyScalar ?? '');
        if (
          pos < lines.length &&
          lines[pos]!.indent === mapIndent &&
          (lines[pos]!.content === ':' || lines[pos]!.content.startsWith(': '))
        ) {
          const valLine = lines[pos]!;
          const afterColon = valLine.content.slice(1).trim();
          pos++;
          if (!afterColon) {
            if (pos < lines.length && lines[pos]!.indent > mapIndent) {
              result[key] = parseBlock(mapIndent + 1, depth + 1);
            } else {
              result[key] = null;
            }
          } else {
            const inlineMap = splitMappingLine(afterColon);
            if (inlineMap) {
              const obj: Record<string, unknown> = Object.create(null);
              const subIndent = mapIndent + 2;
              if (inlineMap.valueRaw) {
                obj[inlineMap.key] = parseScalar(inlineMap.valueRaw, depth + 1);
              } else if (pos < lines.length && lines[pos]!.indent > subIndent) {
                obj[inlineMap.key] = parseBlock(subIndent + 1, depth + 1);
              } else {
                obj[inlineMap.key] = null;
              }
              if (pos < lines.length && lines[pos]!.indent >= subIndent) {
                const extra = parseMapping(lines[pos]!.indent, depth + 1);
                Object.assign(obj, extra);
              }
              result[key] = obj;
            } else {
              result[key] = parseScalar(afterColon, depth + 1);
            }
          }
        } else {
          result[key] = null;
        }
        continue;
      }

      const split = splitMappingLine(line.content);
      if (!split) {
        throw new YamlParseError(`Expected YAML mapping entry at line ${line.lineNo}.`);
      }
      pos++;

      const { key, valueRaw } = split;
      if (valueRaw === '|' || valueRaw === '|-' || valueRaw === '>' || valueRaw === '>-') {
        result[key] = readBlockScalar(mapIndent, valueRaw);
      } else if (valueRaw) {
        // Handle multi-line flow collection if `{` or `[` is unclosed on this line.
        let combined = valueRaw;
        if (
          (combined.startsWith('{') && !combined.endsWith('}')) ||
          (combined.startsWith('[') && !combined.endsWith(']'))
        ) {
          const closer = combined.startsWith('{') ? '}' : ']';
          while (pos < lines.length && !combined.endsWith(closer)) {
            combined = `${combined} ${lines[pos]!.content}`;
            pos++;
          }
        }
        result[key] = parseScalar(combined, depth + 1);
      } else if (pos < lines.length && lines[pos]!.indent > mapIndent) {
        result[key] = parseBlock(mapIndent + 1, depth + 1);
      } else if (
        pos < lines.length &&
        lines[pos]!.indent === mapIndent &&
        (lines[pos]!.content === '-' || lines[pos]!.content.startsWith('- '))
      ) {
        // YAML allows sequences indented at the same level as their mapping key.
        result[key] = parseSequence(mapIndent, depth + 1);
      } else {
        result[key] = null;
      }
    }
    return result;
  }

  return parseBlock(0, 0);
}

/** Parses all YAML documents in a multi-document YAML stream (separated by `---`). */
export function parseYamlDocuments(text: string): unknown[] {
  const docTexts = splitYamlDocuments(text);
  if (docTexts.length === 0) return [Object.create(null)];
  return docTexts.map(parseSingleYamlDocument);
}

export function parseYaml(text: string): unknown {
  return parseYamlDocuments(text)[0] ?? Object.create(null);
}
