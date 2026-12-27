#!/usr/bin/env python3
"""Secret-scan gate for storeguard. Stdlib only, so it runs anywhere Python does.

Nothing leaves the machine until a secret scan passes. This is that scan
(ported from an earlier internal leak-scan gate):

  python scripts/leak_scan.py               # every tracked file in the working tree
  python scripts/leak_scan.py PATH...       # just these files
  python scripts/leak_scan.py --rev A..B    # every blob added by the commits in A..B
  python scripts/leak_scan.py --pre-push    # git pre-push hook mode (reads refs on stdin)

Enable the push gate once per clone:  git config core.hooksPath .githooks

Findings print path:line, the rule and a redacted preview (first 4 characters and the
length), never the secret itself. Exit 0 clean, 1 findings, 2 usage or git error.
Allow a reviewed false positive with "leak-scan: allow" on the same line, or a path
glob in .leakscan-allow at the repo root.
"""
import argparse
import fnmatch
import json
import math
import os
import re
import subprocess
import sys

MAX_BYTES = 5 * 1024 * 1024
ALLOW_MARK = "leak-scan: allow"
ALLOW_FILE = ".leakscan-allow"
ZERO_SHA = "0" * 40

# (rule id, compiled pattern, group holding the secret). High-confidence token formats.
RULES = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"), 0),
    ("aws-access-key-id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"), 1),
    ("github-fine-grained-pat", re.compile(r"\b(github_pat_[A-Za-z0-9_]{60,255})\b"), 1),
    ("stripe-live-key", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,255})\b"), 1),
    ("stripe-test-key", re.compile(r"\b((?:sk|rk)_test_[0-9A-Za-z]{20,255})\b"), 1),
    ("stripe-webhook-secret", re.compile(r"\b(whsec_[0-9A-Za-z]{24,255})\b"), 1),
    ("anthropic-api-key", re.compile(r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})"), 1),
    ("openai-api-key", re.compile(r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b"), 1),
    ("slack-token", re.compile(r"\b(xox[abposr]-[0-9A-Za-z\-]{10,250})\b"), 1),
    ("slack-webhook", re.compile(r"(https://hooks\.slack\.com/services/T[0-9A-Z]{6,}/B[0-9A-Z]{6,}/[0-9A-Za-z]{20,})"), 1),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 1),
    ("resend-api-key", re.compile(r"\b(re_[0-9A-Za-z]{8}_[0-9A-Za-z]{16,})\b"), 1),
    ("npm-token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), 1),
    ("clerk-secret-key", re.compile(r"\b(sk_live_[A-Za-z0-9]{40,}|sk_test_[A-Za-z0-9]{40,})\b"), 1),
]

# A database URL whose password is not an obvious placeholder.
DB_URL = re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^\s:/@'\"]+:([^\s@'\"]+)@[^\s'\"]+)")

# key = "value" assignments whose name says secret and whose value looks random.
ASSIGNMENT = re.compile(
    r"""(?ix)
    \b([a-z0-9_.\-]*(?:api[_\-]?key|secret[_\-]?key|client[_\-]?secret|access[_\-]?token|auth[_\-]?token|
        refresh[_\-]?token|private[_\-]?key|password|passwd|secret|token))\b
    ["']?\s*(?:=|:|=>)\s*["']([A-Za-z0-9+/=_.\-~]{20,})["']
    """
)

PLACEHOLDER = re.compile(
    r"(?i)(x{4,}|\*{3,}|\.\.\.|your|example|sample|placeholder|changeme|change[_\-]?me|dummy|fake|"
    r"redacted|<[^>]*>|\$\{|\{\{|%\(|test[_\-]?(?:key|token|secret|password)|password|passw0rd|secret|pass|"
    r"localhost|0{8,}|1234567)"
)

SECRET_PATHS = [
    ".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa", "id_rsa.*", "id_ed25519",
    "id_ed25519.*", "id_ecdsa", "*.ppk", ".npmrc", ".netrc", ".steadywrk-keys.env", "credentials.json",
    "service-account*.json",
]
SAFE_PATHS = [".env.example", ".env.sample", ".env.template", "*.env.example"]


def entropy(value):
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def redact(secret):
    return f"{secret[:4]}... ({len(secret)} chars)"


def scan_text(path, text):
    """Return findings for one file's text: dicts with path, line, rule, preview."""
    findings = []

    def add(line_no, rule, secret):
        findings.append({"path": path, "line": line_no, "rule": rule, "preview": redact(secret)})

    for line_no, line in enumerate(text.splitlines(), 1):
        if ALLOW_MARK in line:
            continue
        hit = False
        for rule, pattern, group in RULES:
            for m in pattern.finditer(line):
                add(line_no, rule, m.group(group))
                hit = True
        for m in DB_URL.finditer(line):
            password = m.group(2)
            if not PLACEHOLDER.search(password) and len(password) >= 8:
                add(line_no, "database-url-password", password)
                hit = True
        if hit:
            continue
        for m in ASSIGNMENT.finditer(line):
            value = m.group(2)
            if PLACEHOLDER.search(value) or entropy(value) < 4.0:
                continue
            if not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
                continue
            add(line_no, "generic-secret-assignment", value)
    return findings


def scan_path_name(path):
    name = os.path.basename(path)
    if any(fnmatch.fnmatch(name, g) for g in SAFE_PATHS):
        return []
    if any(fnmatch.fnmatch(name, g) for g in SECRET_PATHS):
        return [{"path": path, "line": 0, "rule": "secret-file-name", "preview": name}]
    return []


def decode(data):
    if len(data) > MAX_BYTES or b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def load_allow(root):
    try:
        with open(os.path.join(root, ALLOW_FILE), encoding="utf-8") as fh:
            return [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return []


def allowed(path, globs):
    return any(fnmatch.fnmatch(path, g) for g in globs)


def git(root, *args, input_bytes=None):
    proc = subprocess.run(["git", "-C", root, *args], input=input_bytes, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def iter_worktree(root, paths=None):
    if paths is None:
        paths = [p for p in git(root, "ls-files", "-z").decode("utf-8", errors="replace").split("\0") if p]
    for path in paths:
        try:
            with open(os.path.join(root, path), "rb") as fh:
                yield path, fh.read(MAX_BYTES + 1)
        except OSError:
            continue


def iter_revs(root, rev_args):
    """Every blob reachable from rev_args (e.g. ["B", "^A"]), with the path git first saw it at."""
    listing = git(root, "rev-list", "--objects", *rev_args).decode("utf-8", errors="replace")
    objects = {}
    for line in listing.splitlines():
        sha, _, path = line.partition(" ")
        if path and sha not in objects:
            objects[sha] = path
    if not objects:
        return
    check = git(root, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                input_bytes="".join(f"{sha}\n" for sha in objects).encode())
    blobs = [parts[0] for parts in (ln.split() for ln in check.decode().splitlines())
             if parts[1] == "blob" and int(parts[2]) <= MAX_BYTES]
    for sha in blobs:
        yield objects[sha], git(root, "cat-file", "blob", sha)


def pre_push_revs(stdin_text):
    """Turn git's pre-push stdin into rev-list arguments for the commits being pushed."""
    revs = []
    for line in stdin_text.splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        _local_ref, local_sha, _remote_ref, remote_sha = parts
        if local_sha == ZERO_SHA:
            continue  # deleting a remote branch pushes no content
        revs.append(local_sha)
        if remote_sha != ZERO_SHA:
            revs.append(f"^{remote_sha}")
    if revs:
        revs.append("--not")
        revs.append("--remotes")
    return revs


def scan(entries, allow_globs):
    findings = []
    seen = set()
    for path, data in entries:
        if allowed(path, allow_globs):
            continue
        found = scan_path_name(path)
        text = decode(data)
        if text is not None:
            found += scan_text(path, text)
        for f in found:
            key = (f["path"], f["line"], f["rule"], f["preview"])
            if key not in seen:
                seen.add(key)
                findings.append(f)
    return findings


def main(argv=None, stdin=None):
    parser = argparse.ArgumentParser(description="Scan tracked files or pushed commits for secrets.")
    parser.add_argument("paths", nargs="*", help="files to scan (default: every tracked file)")
    parser.add_argument("--rev", help="scan blobs added by a revision range, e.g. origin/main..HEAD")
    parser.add_argument("--pre-push", action="store_true", help="git pre-push hook mode; refs on stdin")
    parser.add_argument("--root", default=None, help="repository root (default: git toplevel of cwd)")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    args = parser.parse_args(argv)
    if sum(bool(x) for x in (args.paths, args.rev, args.pre_push)) > 1:
        parser.print_usage(sys.stderr)
        print("choose one of PATH..., --rev or --pre-push", file=sys.stderr)
        return 2

    try:
        root = args.root or git(os.getcwd(), "rev-parse", "--show-toplevel").decode().strip()
        allow_globs = load_allow(root)
        if args.pre_push:
            revs = pre_push_revs((stdin or sys.stdin).read())
            entries = iter_revs(root, revs) if revs else iter([])
            scope = "commits being pushed"
        elif args.rev:
            if ".." in args.rev:
                base, _, head = args.rev.partition("..")
                revs = [head or "HEAD", f"^{base}"]
            else:
                revs = [args.rev]
            entries = iter_revs(root, revs)
            scope = f"blobs in {args.rev}"
        else:
            entries = iter_worktree(root, [os.path.relpath(os.path.abspath(p), root).replace(os.sep, "/")
                                           for p in args.paths] or None)
            scope = "given files" if args.paths else "tracked files"
        findings = scan(entries, allow_globs)
    except RuntimeError as exc:
        print(f"leak-scan: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"ok": not findings, "scope": scope, "findings": findings}, indent=2))
    elif findings:
        for f in findings:
            print(f"{f['path']}:{f['line']}: {f['rule']}: {f['preview']}")
        print(f"leak-scan: {len(findings)} finding(s) in {scope}. Remove them, or mark a reviewed "
              f"false positive with '{ALLOW_MARK}' on the line.", file=sys.stderr)
    else:
        print(f"leak-scan: clean ({scope}).")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
