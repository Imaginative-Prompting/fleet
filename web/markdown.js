/**
 * Lightweight zero-dependency GitHub-Flavored Markdown renderer for Fleet Deck.
 * Supports GFM tables, fenced code blocks with copy button, nested & task lists,
 * headings h1-h6, blockquotes, strikethrough, inline code protection, and safe URL rewriting.
 */

export function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isLocalFileRef(raw) {
  const s = String(raw || "").trim();
  return /^file:\/\//i.test(s) || /^\/(?:Users|tmp|var|opt|etc|System|Applications)\//.test(s);
}

function safeHref(raw, rewriteUrl) {
  const unescaped = String(raw || "").trim();
  const rewritten = typeof rewriteUrl === "function" ? String(rewriteUrl(unescaped) || "").trim() : unescaped;
  if (!rewritten) return "";
  if (rewritten.startsWith("/") || rewritten.startsWith("#")) return rewritten;
  if (/^(https?:|po:)/i.test(rewritten)) return rewritten;
  return "";
}

function trimTrailingUrlPunct(url) {
  let clean = url;
  let trail = "";
  while (clean.length > 0 && /[.,;:!?]$/.test(clean)) {
    trail = clean.slice(-1) + trail;
    clean = clean.slice(0, -1);
  }
  while (clean.endsWith(")")) {
    const opens = (clean.match(/\(/g) || []).length;
    const closes = (clean.match(/\)/g) || []).length;
    if (closes > opens) {
      trail = ")" + trail;
      clean = clean.slice(0, -1);
    } else {
      break;
    }
  }
  return { clean, trail };
}

function renderEmphasis(escaped) {
  let out = escaped;
  out = out.replace(/\*\*\*([^*\n]+?)\*\*\*/g, "<strong><em>$1</em></strong>");
  out = out.replace(/\*\*([^*\n]+?)\*\*/g, "<strong>$1</strong>");
  out = out.replace(/(^|[^A-Za-z0-9_])__([^_\n]+?)__(?![A-Za-z0-9_])/g, "$1<strong>$2</strong>");
  out = out.replace(/~~([^~\n]+?)~~/g, "<del>$1</del>");
  out = out.replace(/(^|[^*])\*([^*\n]+?)\*(?!\*)/g, "$1<em>$2</em>");
  out = out.replace(/(^|[^A-Za-z0-9_])_([^_\n]+?)_(?![A-Za-z0-9_])/g, "$1<em>$2</em>");
  return out;
}

export function renderInlineMarkdown(rawLine, { rewriteUrl = null } = {}) {
  const codes = [];
  const links = [];

  // 1. Protect inline code spans first so *, _, ~, | inside code stay literal
  let text = String(rawLine ?? "").replace(/(`+)([\s\S]*?)\1/g, (full, ticks, inner) => {
    if (inner.includes("\n")) return full;
    const idx = codes.length;
    const trimmed = inner.length >= 2 && inner.startsWith(" ") && inner.endsWith(" ") && inner.trim() ? inner.slice(1, -1) : inner;
    codes.push(`<code>${escapeHtml(trimmed)}</code>`);
    return `\u0001CODE${idx}\u0001`;
  });

  // 2. Escape remaining HTML
  text = escapeHtml(text);

  // 3. Convert Markdown links [label](url) before emphasis rules so URL chars (_, *) are untouched
  text = text.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (full, label, rawUrl) => {
    const decodedUrl = rawUrl.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;/g, "'");
    if (isLocalFileRef(decodedUrl)) {
      const idx = codes.length;
      codes.push(`<code class="md-file-ref">${renderEmphasis(label)}</code>`);
      return `\u0001CODE${idx}\u0001`;
    }
    const href = safeHref(decodedUrl, rewriteUrl);
    if (!href) return label;
    const idx = links.length;
    links.push(
      `<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${renderEmphasis(label)}</a>`
    );
    return `\u0001LINK${idx}\u0001`;
  });

  // 4. Auto-link bare http(s):// and po:// URLs
  text = text.replace(/(^|[\s(>])((?:po:\/\/|https?:\/\/)[^\s<"]+)/g, (full, lead, rawUrl) => {
    const { clean, trail } = trimTrailingUrlPunct(rawUrl);
    const decodedUrl = clean.replace(/&amp;/g, "&");
    const href = safeHref(decodedUrl, rewriteUrl);
    if (!href) return full;
    const idx = links.length;
    links.push(`<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${clean}</a>`);
    return `${lead}\u0001LINK${idx}\u0001${trail}`;
  });

  // 5. Apply emphasis & strikethrough
  text = renderEmphasis(text);

  // 6. Restore links and inline code placeholders
  text = text.replace(/\u0001LINK(\d+)\u0001/g, (_, i) => links[Number(i)] || "");
  text = text.replace(/\u0001CODE(\d+)\u0001/g, (_, i) => codes[Number(i)] || "");
  return text;
}

function splitTableRow(line) {
  let s = String(line || "").trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);

  const cells = [];
  let cur = "";
  let backtickRun = 0;

  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (ch === "\\" && i + 1 < s.length && s[i + 1] === "|") {
      cur += "|";
      i += 1;
      continue;
    }
    if (ch === "`") {
      let n = 1;
      while (s[i + n] === "`") n += 1;
      if (backtickRun === 0) backtickRun = n;
      else if (backtickRun === n) backtickRun = 0;
      cur += s.slice(i, i + n);
      i += n - 1;
      continue;
    }
    if (ch === "|" && backtickRun === 0) {
      cells.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function parseTableAlignRow(line) {
  const raw = String(line || "").trim();
  if (!raw.includes("|")) return null;
  const cells = splitTableRow(raw);
  if (!cells.length) return null;
  const aligns = [];
  for (const c of cells) {
    if (!c || !/^:?-+:?$/.test(c)) return null;
    if (c.startsWith(":") && c.endsWith(":")) aligns.push("center");
    else if (c.endsWith(":")) aligns.push("right");
    else aligns.push("left");
  }
  return aligns;
}

function isTableDataCandidate(line) {
  const t = String(line || "").trim();
  if (!t || !t.includes("|")) return false;
  if (/^\s*```|^\s*~~~|^\s*>\s|^\s*#{1,6}\s/.test(line)) return false;
  return true;
}

function isBlockStart(line, nextLine) {
  const t = line.trim();
  if (!t) return true;
  if (/^\u0001CB(\d+)\u0001$/.test(t)) return true;
  if (/^#{1,6}\s+/.test(t)) return true;
  if (/^([*\-_])(?:\s*\1){2,}\s*$/.test(t)) return true;
  if (/^>\s?/.test(t)) return true;
  if (/^\s*[-*+]\s+/.test(line) || /^\s*\d+\.\s+/.test(line)) return true;
  if (nextLine && isTableDataCandidate(line) && parseTableAlignRow(nextLine)) return true;
  return false;
}

function parseListBlock(lines, startIdx, opts) {
  const stack = [];
  const rootItems = [];

  const listMatch = (ln) => {
    const um = /^(\s*)([-*+])\s+(.*)$/.exec(ln);
    if (um) return { indent: um[1].replace(/\t/g, "  ").length, type: "ul", body: um[3] };
    const om = /^(\s*)(\d+)[.)]\s+(.*)$/.exec(ln);
    if (om) return { indent: om[1].replace(/\t/g, "  ").length, type: "ol", body: om[3], from: Number(om[2]) };
    return null;
  };

  let i = startIdx;
  const items = [];
  while (i < lines.length) {
    const ln = lines[i];
    if (!ln.trim()) {
      // Allow single blank line only if next non-empty line continues at list indent
      const nxt = lines[i + 1];
      if (nxt && listMatch(nxt)) {
        i += 1;
        continue;
      }
      break;
    }
    const lm = listMatch(ln);
    if (!lm) {
      // Continuation line attached to previous list item
      if (items.length && /^\s{2,}\S/.test(ln) && !isBlockStart(ln, lines[i + 1])) {
        items[items.length - 1].extra.push(ln.trim());
        i += 1;
        continue;
      }
      break;
    }
    const taskM = /^\[( |x|X)\]\s+(.*)$/.exec(lm.body);
    items.push({
      indent: lm.indent,
      type: lm.type,
      from: lm.from,
      task: taskM ? taskM[1].toLowerCase() === "x" : null,
      text: taskM ? taskM[2] : lm.body,
      extra: [],
    });
    i += 1;
  }

  let html = "";
  for (let idx = 0; idx < items.length; idx += 1) {
    const it = items[idx];
    while (stack.length > 0 && it.indent < stack[stack.length - 1].indent) {
      const closed = stack.pop();
      html += `</li></${closed.type}>`;
    }
    if (stack.length === 0 || it.indent > stack[stack.length - 1].indent) {
      stack.push({ type: it.type, indent: it.indent });
      const hasTask = it.task !== null;
      html += `<${it.type}${hasTask ? ' class="md-task-list"' : ""}${it.from > 1 ? ` start="${it.from}"` : ""}>`;
    } else {
      const top = stack[stack.length - 1];
      if (top.type !== it.type) {
        html += `</li></${top.type}><${it.type}>`;
        top.type = it.type;
      } else {
        html += "</li>";
      }
    }
    const fullText = [it.text, ...it.extra].join(" ");
    const inlineHtml = renderInlineMarkdown(fullText, opts);
    if (it.task !== null) {
      html += `<li class="md-task-item"><span class="md-check${it.task ? " is-done" : ""}" aria-hidden="true">${it.task ? "&#10003;" : ""}</span><span>${inlineHtml}</span>`;
    } else {
      html += `<li>${inlineHtml}`;
    }
  }
  while (stack.length > 0) {
    const closed = stack.pop();
    html += `</li></${closed.type}>`;
  }
  rootItems.push(html);
  return { html: rootItems.join(""), nextIdx: i };
}

export function renderMarkdown(text, opts = {}) {
  const src = String(text ?? "").replace(/\r\n/g, "\n");
  if (!src.trim()) return `<p></p>`;

  // 1. Extract fenced code blocks (` ``` ` and `~~~`) before parsing blocks
  const codeBlocks = [];
  const rawLines = src.split("\n");
  const strippedLines = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const fm = /^\s{0,3}(`{3,}|~{3,})\s*([A-Za-z0-9_+.-]*).*$/.exec(rawLines[i]);
    if (fm) {
      const fence = fm[1];
      const ch = fence[0];
      const len = fence.length;
      const lang = fm[2] || "text";
      const codeLines = [];
      let j = i + 1;
      const closeRe = new RegExp(`^\\s{0,3}${ch === "`" ? "`" : "~"}{${len},}\\s*$`);
      while (j < rawLines.length && !closeRe.test(rawLines[j])) {
        codeLines.push(rawLines[j]);
        j += 1;
      }
      const idx = codeBlocks.length;
      codeBlocks.push(`
      <div class="code-block">
        <div class="code-head">
          <span>${escapeHtml(lang)}</span>
          <button class="code-copy-btn" type="button" data-action="copy-code">Copy</button>
        </div>
        <pre><code>${escapeHtml(codeLines.join("\n"))}</code></pre>
      </div>`);
      strippedLines.push(`\u0001CB${idx}\u0001`);
      i = j;
      continue;
    }
    strippedLines.push(rawLines[i]);
  }

  // 2. Parse blocks: code placeholders, headings, hr, tables, blockquotes, lists, paragraphs
  const blocks = [];
  let i = 0;
  while (i < strippedLines.length) {
    const ln = strippedLines[i];
    const trimmed = ln.trim();
    if (!trimmed) {
      i += 1;
      continue;
    }

    const cbM = /^\u0001CB(\d+)\u0001$/.exec(trimmed);
    if (cbM) {
      blocks.push(codeBlocks[Number(cbM[1])] || "");
      i += 1;
      continue;
    }

    const hM = /^(#{1,6})\s+(.+?)\s*#*$/.exec(trimmed);
    if (hM) {
      const level = hM[1].length;
      const clsLvl = Math.min(4, level);
      blocks.push(`<h${level} class="md-h md-h${clsLvl}">${renderInlineMarkdown(hM[2], opts)}</h${level}>`);
      i += 1;
      continue;
    }

    if (/^([*\-_])(?:\s*\1){2,}\s*$/.test(trimmed)) {
      blocks.push(`<hr class="md-hr">`);
      i += 1;
      continue;
    }

    // GFM Table: header row + align row + >=0 body rows
    if (i + 1 < strippedLines.length && isTableDataCandidate(ln)) {
      const aligns = parseTableAlignRow(strippedLines[i + 1]);
      if (aligns) {
        const headers = splitTableRow(ln);
        const colCount = Math.max(aligns.length, headers.length);
        const ths = Array.from({ length: colCount }, (_, c) => {
          const al = aligns[c] || "left";
          const stAttr = al !== "left" ? ` style="text-align:${al}"` : "";
          return `<th${stAttr}>${renderInlineMarkdown(headers[c] || "", opts)}</th>`;
        }).join("");

        const rowsHtml = [];
        let j = i + 2;
        while (j < strippedLines.length && isTableDataCandidate(strippedLines[j])) {
          const cells = splitTableRow(strippedLines[j]);
          const tds = Array.from({ length: colCount }, (_, c) => {
            const al = aligns[c] || "left";
            const stAttr = al !== "left" ? ` style="text-align:${al}"` : "";
            return `<td${stAttr}>${renderInlineMarkdown(cells[c] || "", opts)}</td>`;
          }).join("");
          rowsHtml.push(`<tr>${tds}</tr>`);
          j += 1;
        }
        blocks.push(
          `<div class="md-table-wrap"><table class="md-table"><thead><tr>${ths}</tr></thead>${
            rowsHtml.length ? `<tbody>${rowsHtml.join("")}</tbody>` : ""
          }</table></div>`
        );
        i = j;
        continue;
      }
    }

    // Blockquote: merge consecutive `>` lines
    if (/^>\s?/.test(trimmed)) {
      const qLines = [];
      while (i < strippedLines.length && /^>\s?/.test(strippedLines[i].trim())) {
        qLines.push(strippedLines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      blocks.push(`<blockquote class="md-quote">${renderMarkdown(qLines.join("\n"), opts)}</blockquote>`);
      continue;
    }

    // Lists (unordered / ordered / task, with nesting)
    if (/^\s*[-*+]\s+/.test(ln) || /^\s*\d+[.)]\s+/.test(ln)) {
      const { html, nextIdx } = parseListBlock(strippedLines, i, opts);
      blocks.push(html);
      i = nextIdx;
      continue;
    }

    // Paragraph: collect contiguous non-block lines
    const pLines = [];
    while (i < strippedLines.length) {
      const cur = strippedLines[i];
      if (!cur.trim() || isBlockStart(cur, strippedLines[i + 1])) break;
      pLines.push(cur.trim());
      i += 1;
    }
    if (pLines.length) {
      blocks.push(`<p>${pLines.map((pl) => renderInlineMarkdown(pl, opts)).join("<br>")}</p>`);
    } else {
      i += 1;
    }
  }

  let res = blocks.join("") || `<p></p>`;
  res = res.replace(/\u0001CB(\d+)\u0001/g, (_, idx) => codeBlocks[Number(idx)] || "");
  return res;
}
