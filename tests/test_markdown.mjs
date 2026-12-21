import test from "node:test";
import assert from "node:assert/strict";
import { renderInlineMarkdown, renderMarkdown } from "../web/markdown.js";

test("renders GFM tables with alignment, backtick pipes, and inline formatting", () => {
  const md = [
    "| Account | 5h | Weekly | Notes |",
    "| :--- | :---: | ---: | --- |",
    "| `claude-1` | **12%** | 86% | Run `a \\| b` ok |",
    "| antigravity | 11% | 3% | ~~old~~ *active* |",
  ].join("\n");

  const html = renderMarkdown(md);
  assert.match(html, /<div class="md-table-wrap"><table class="md-table"><thead><tr>/);
  assert.match(html, /<th style="text-align:center">5h<\/th>/);
  assert.match(html, /<th style="text-align:right">Weekly<\/th>/);
  assert.match(html, /<td><code>claude-1<\/code><\/td>/);
  assert.match(html, /<td>Run <code>a \| b<\/code> ok<\/td>/);
  assert.match(html, /<td><del>old<\/del> <em>active<\/em><\/td>/);
});

test("renders headings h1-h4, task lists, nested lists, and blockquotes", () => {
  const md = [
    "# Title",
    "### Sub",
    "- [x] Ship parser",
    "- [ ] Verify table",
    "- Parent",
    "  - Nested bullet",
    "  1. Ordered sub",
    "",
    "> First quote line",
    "> Second quote line",
  ].join("\n");

  const html = renderMarkdown(md);
  assert.match(html, /<h1 class="md-h md-h1">Title<\/h1>/);
  assert.match(html, /<h3 class="md-h md-h3">Sub<\/h3>/);
  assert.match(html, /<ul class="md-task-list"><li class="md-task-item"><span class="md-check is-done"/);
  assert.match(html, /<li>Parent<ul><li>Nested bullet<\/li><\/ul><ol><li>Ordered sub<\/li><\/ol><\/li>/);
  assert.match(html, /<blockquote class="md-quote"><p>First quote line<br>Second quote line<\/p><\/blockquote>/);
});

test("preserves snake_case and code spans while escaping XSS", () => {
  const line = "Check `foo_bar*baz*` and snake_case_name with <script>alert(1)</script> & [bad](javascript:alert(1))";
  const out = renderInlineMarkdown(line);
  assert.match(out, /<code>foo_bar\*baz\*<\/code>/);
  assert.ok(out.includes("snake_case_name"));
  assert.ok(!out.includes("<em>case</em>"));
  assert.ok(!out.includes("<script>"));
  assert.ok(out.includes("&lt;script&gt;"));
  assert.ok(!out.includes("javascript:"));
});

test("renders fenced backtick and tilde code blocks with copy button", () => {
  const md = "```bash\ngit status -s\n```\n\n~~~ts\nconst x = 1;\n~~~";
  const html = renderMarkdown(md);
  assert.equal((html.match(/data-action="copy-code"/g) || []).length, 2);
  assert.match(html, /<pre><code>git status -s<\/code><\/pre>/);
  assert.match(html, /<span>ts<\/span>/);
});

test("rewrites po:// and localhost URLs without eating trailing punctuation", () => {
  const html = renderMarkdown("See [board](po://demo-app/split-flow) or http://overview.localhost:7380/#/notes.", {
    rewriteUrl: (u) =>
      u.startsWith("po://") ? `http://100.64.0.23:7780/#/${u.slice(5)}` : u.replace("overview.localhost:7380", "100.64.0.23:7780"),
  });
  assert.match(html, /href="http:\/\/100\.64\.0\.23:7780\/#\/demo-app\/split-flow"/);
  assert.match(html, /href="http:\/\/100\.64\.0\.23:7780\/#\/notes"[^>]*>[^<]+<\/a>\./);
});

test("renders local file:// and host path markdown links as code chips instead of dead anchors", () => {
  const md = [
    "Edited [server.py](file:///Users/demo/Documents/GitHub/fleet-deck/fleetd/server.py#L12) and",
    "verified [CODEX-WRITTEN FILES](/Users/demo/Documents/GitHub/foo.md:8).",
  ].join(" ");
  const html = renderMarkdown(md);
  assert.match(html, /<code class="md-file-ref">server\.py<\/code>/);
  assert.match(html, /<code class="md-file-ref">CODEX-WRITTEN FILES<\/code>/);
  assert.ok(!html.includes('href="/Users/'));
  assert.ok(!html.includes('href="file://'));
});
