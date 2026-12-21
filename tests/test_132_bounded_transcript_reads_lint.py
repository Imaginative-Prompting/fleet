"""AST lint test: forbid unbounded whole-file reads of transcripts, rollouts, JSONLs, logs, or `projects/`.

Prevents OOM / gpu-guard kills caused by calling `Path.read_text()`, `Path.read_bytes()`,
`open(...).read()` (with no size limit), `.readlines()`, or `json.load(open(...))` on files
that can grow to hundreds of megabytes or gigabytes.

Small fixed-size files that happen to match a keyword may opt out ONLY with an explicit inline
comment `# bounded-read-ok: <why>`.
"""
from __future__ import annotations

import tests._bootstrap  # noqa: F401 - must be imported before fleetd.*

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = ("fleetd", "bin", "tools")

SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "transcript",
    "rollout",
    "jsonl",
    "log",
    "projects/",
)

BOUNDED_OK_RE = re.compile(r"#\s*bounded-read-ok:\s*\S+")


def _iter_python_sources(repo_root: Path) -> list[Path]:
    out: list[Path] = []
    for dname in SCAN_DIRS:
        base = repo_root / dname
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            if "__pycache__" in p.parts:
                continue
            if p.suffix == ".py":
                out.append(p)
                continue
            # Also scan extensionless Python scripts (e.g. bin/fleet)
            if not p.suffix:
                try:
                    with p.open("rb") as fh:
                        first = fh.readline(128)
                    if b"python" in first and first.startswith(b"#!"):
                        out.append(p)
                except OSError:
                    pass
    return out


def _name_mentions_sensitive(text: str) -> bool:
    low = text.lower()
    for kw in SENSITIVE_KEYWORDS:
        if kw == "log":
            # Match `log`, `logs`, `log_path`, `audit_log`, etc., without false-matching `dialog`/`catalog`/`login`/`logout`/`blog`/`slug`
            if re.search(r"(?:^|[^a-z])logs?(?:[^a-z]|$)", low) or "log_" in low or "_log" in low or ".log" in low:
                return True
        elif kw in low:
            return True
    return False


def _expr_mentions_sensitive(node: ast.AST | None, tainted_vars: set[str]) -> bool:
    if node is None:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            if sub.id in tainted_vars or _name_mentions_sensitive(sub.id):
                return True
        elif isinstance(sub, ast.Attribute):
            if _name_mentions_sensitive(sub.attr):
                return True
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if _name_mentions_sensitive(sub.value):
                return True
    return False


def _is_open_call(node: ast.AST) -> ast.Call | None:
    if not isinstance(node, ast.Call):
        return None
    fn = node.func
    if isinstance(fn, ast.Name) and fn.id == "open":
        return node
    if isinstance(fn, ast.Attribute) and fn.attr == "open":
        return node
    return None


def _open_target_is_sensitive(call: ast.Call, tainted_vars: set[str]) -> bool:
    if isinstance(call.func, ast.Attribute) and call.func.attr == "open":
        return _expr_mentions_sensitive(call.func.value, tainted_vars)
    if call.args:
        return _expr_mentions_sensitive(call.args[0], tainted_vars)
    for kw in call.keywords:
        if kw.arg == "file":
            return _expr_mentions_sensitive(kw.value, tainted_vars)
    return False


def _read_has_no_size(call: ast.Call) -> bool:
    if not call.args and not call.keywords:
        return True
    if call.args:
        arg0 = call.args[0]
        if isinstance(arg0, ast.Constant) and (arg0.value is None or (isinstance(arg0.value, int) and arg0.value < 0)):
            return True
        return False
    for kw in call.keywords:
        if kw.arg in ("size", "n"):
            if isinstance(kw.value, ast.Constant) and (kw.value.value is None or (isinstance(kw.value.value, int) and kw.value.value < 0)):
                return True
            return False
    return True


def _has_bounded_ok_comment(lines: list[str], lineno: int, end_lineno: int | None = None) -> bool:
    hi = min(len(lines), max(lineno, end_lineno or lineno))
    lo = max(1, lineno - 1)
    for ln_no in range(lo, hi + 1):
        if BOUNDED_OK_RE.search(lines[ln_no - 1]):
            return True
    return False


def _iter_scope_nodes(node: ast.AST):
    """Yield AST nodes in the current scope ONLY (do not descend into nested functions/classes)."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield child
        yield from _iter_scope_nodes(child)


def _collect_tainted_names(node: ast.AST, base_tainted: set[str]) -> tuple[set[str], set[str]]:
    """Return `(tainted_path_vars, tainted_file_handles)` within the current scope body only."""
    tainted_paths = set(base_tainted)
    tainted_handles: set[str] = set()

    # Two tiny passes handle `p = get_transcript_path(); f = open(p)` in either declaration order.
    for _ in range(2):
        for sub in _iter_scope_nodes(node):
            if isinstance(sub, ast.Assign):
                if _expr_mentions_sensitive(sub.value, tainted_paths):
                    for tgt in sub.targets:
                        for n in ast.walk(tgt):
                            if isinstance(n, ast.Name):
                                tainted_paths.add(n.id)
                                if _is_open_call(sub.value):
                                    tainted_handles.add(n.id)
            elif isinstance(sub, ast.AnnAssign) and sub.value is not None:
                if _expr_mentions_sensitive(sub.value, tainted_paths):
                    if isinstance(sub.target, ast.Name):
                        tainted_paths.add(sub.target.id)
                        if _is_open_call(sub.value):
                            tainted_handles.add(sub.target.id)
            elif isinstance(sub, (ast.For, ast.AsyncFor)):
                if _expr_mentions_sensitive(sub.iter, tainted_paths):
                    for n in ast.walk(sub.target):
                        if isinstance(n, ast.Name):
                            tainted_paths.add(n.id)
            elif isinstance(sub, (ast.With, ast.AsyncWith)):
                for item in sub.items:
                    oc = _is_open_call(item.context_expr)
                    if oc is not None and _open_target_is_sensitive(oc, tainted_paths):
                        if isinstance(item.optional_vars, ast.Name):
                            tainted_handles.add(item.optional_vars.id)
    return tainted_paths, tainted_handles


def scan_source_for_unbounded_reads(src: str, relpath: str) -> list[str]:
    """Return list of lint violation strings for one Python source file."""
    tree = ast.parse(src, filename=relpath)
    lines = src.splitlines()
    violations: list[str] = []

    def _scan_scope(scope_node: ast.AST, inherited_paths: set[str], inherited_handles: set[str]) -> None:
        local_seed = set(inherited_paths)
        if isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in list(scope_node.args.posonlyargs) + list(scope_node.args.args) + list(scope_node.args.kwonlyargs):
                if _name_mentions_sensitive(arg.arg):
                    local_seed.add(arg.arg)
        tainted_paths, new_handles = _collect_tainted_names(scope_node, local_seed)
        tainted_handles = set(inherited_handles) | new_handles

        # Inspect Call nodes directly inside this scope (descending into nested functions/classes with isolated scopes)
        def _walk_non_nested(n: ast.AST) -> None:
            for child in ast.iter_child_nodes(n):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    _scan_scope(child, tainted_paths, tainted_handles)
                    continue
                if isinstance(child, ast.Call):
                    _check_call(child)
                _walk_non_nested(child)

        def _check_call(call: ast.Call) -> None:
            lineno = getattr(call, "lineno", 1)
            end_lineno = getattr(call, "end_lineno", lineno)
            if _has_bounded_ok_comment(lines, lineno, end_lineno):
                return
            fn = call.func
            # 1. Path.read_text() / Path.read_bytes()
            if isinstance(fn, ast.Attribute) and fn.attr in ("read_text", "read_bytes"):
                if _expr_mentions_sensitive(fn.value, tainted_paths):
                    snippet = lines[lineno - 1].strip()[:110]
                    violations.append(f"{relpath}:{lineno}: unbounded .{fn.attr}() -> {snippet}")
                    return

            # 2. fh.read() / open(...).read() with no size limit
            if isinstance(fn, ast.Attribute) and fn.attr == "read" and _read_has_no_size(call):
                oc = _is_open_call(fn.value)
                if oc is not None and _open_target_is_sensitive(oc, tainted_paths):
                    snippet = lines[lineno - 1].strip()[:110]
                    violations.append(f"{relpath}:{lineno}: unbounded open(...).read() -> {snippet}")
                    return
                if isinstance(fn.value, ast.Name) and fn.value.id in tainted_handles:
                    snippet = lines[lineno - 1].strip()[:110]
                    violations.append(f"{relpath}:{lineno}: unbounded {fn.value.id}.read() -> {snippet}")
                    return

            # 3. fh.readlines() / open(...).readlines()
            if isinstance(fn, ast.Attribute) and fn.attr == "readlines":
                oc = _is_open_call(fn.value)
                if oc is not None and _open_target_is_sensitive(oc, tainted_paths):
                    snippet = lines[lineno - 1].strip()[:110]
                    violations.append(f"{relpath}:{lineno}: unbounded open(...).readlines() -> {snippet}")
                    return
                if isinstance(fn.value, ast.Name) and fn.value.id in tainted_handles:
                    snippet = lines[lineno - 1].strip()[:110]
                    violations.append(f"{relpath}:{lineno}: unbounded {fn.value.id}.readlines() -> {snippet}")
                    return

            # 4. json.load(open(...)) or json.load(fh)
            if isinstance(fn, ast.Attribute) and fn.attr == "load" and isinstance(fn.value, ast.Name) and fn.value.id == "json":
                if call.args:
                    arg0 = call.args[0]
                    oc = _is_open_call(arg0)
                    if oc is not None and _open_target_is_sensitive(oc, tainted_paths):
                        snippet = lines[lineno - 1].strip()[:110]
                        violations.append(f"{relpath}:{lineno}: unbounded json.load(open(...)) -> {snippet}")
                        return
                    if isinstance(arg0, ast.Name) and arg0.id in tainted_handles:
                        snippet = lines[lineno - 1].strip()[:110]
                        violations.append(f"{relpath}:{lineno}: unbounded json.load({arg0.id}) -> {snippet}")
                        return

        _walk_non_nested(scope_node)

    _scan_scope(tree, set(), set())
    return violations


class TestBoundedTranscriptReadsLint(unittest.TestCase):
    def test_01_lint_catches_all_forbidden_patterns_and_respects_inline_allow_comment(self) -> None:
        bad_src = """
import json
from pathlib import Path

def bad_examples(transcript_path: Path, rollout_file: Path, log_path: Path):
    a = transcript_path.read_text()
    b = rollout_file.read_bytes()
    c = open(log_path).read()
    with open("projects/demo/foo.jsonl") as fh:
        d = fh.read()
        e = fh.readlines()
    f = json.load(open(transcript_path))
    return a, b, c, d, e, f

def ok_examples(transcript_path: Path, small_log: Path):
    x = small_log.read_text()  # bounded-read-ok: tiny fixed-size test fixture
    with open(transcript_path, "rb") as fh:
        chunk = fh.read(4096)
        for line in fh:
            pass
    return x, chunk
"""
        hits = scan_source_for_unbounded_reads(bad_src, "synthetic.py")
        self.assertEqual(len(hits), 6, "\n".join(hits))
        self.assertTrue(any(".read_text()" in h for h in hits))
        self.assertTrue(any(".read_bytes()" in h for h in hits))
        self.assertTrue(any("open(...).read()" in h for h in hits))
        self.assertTrue(any("fh.read()" in h for h in hits))
        self.assertTrue(any("fh.readlines()" in h for h in hits))
        self.assertTrue(any("json.load(open(...))" in h for h in hits))

    def test_02_no_unbounded_reads_in_fleetd_bin_or_tools(self) -> None:
        all_violations: list[str] = []
        for path in _iter_python_sources(REPO_ROOT):
            rel = str(path.relative_to(REPO_ROOT))
            src = path.read_text(encoding="utf-8", errors="replace")
            all_violations.extend(scan_source_for_unbounded_reads(src, rel))
        self.assertEqual(
            all_violations,
            [],
            "Found unbounded reads of transcript/rollout/jsonl/log/projects/ files "
            "(stream/seek or add `# bounded-read-ok: <why>` for small fixed-size files):\n"
            + "\n".join(all_violations),
        )


if __name__ == "__main__":
    unittest.main()
