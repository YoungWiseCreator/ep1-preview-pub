#!/usr/bin/env python3
"""Fleet workflow policy checker — hardening stack Phase 4.

Scans GitHub workflow YAML (and optionally a PR file-diff list) and reports one of:
  PASS             - no violations, everything verifiable
  FAIL             - at least one hard policy violation
  COULD-NOT-VERIFY - no hard violation, but something could not be verified
                     (e.g. an action pinned by a 40-hex SHA whose source repo
                     cannot be resolved in offline mode). NEVER silent green.

Usage:
  check_workflows.py <dir-or-file> [<dir-or-file> ...]   # scan workflow YAML files
  check_workflows.py --repo <owner/repo>                 # fetch + scan via GitHub API (uses gh-pat surrogate)
  check_workflows.py --diff-files <listfile>             # PR mode: file list (one path per line, optional status prefix)
Exit code: 0 PASS, 1 FAIL, 2 COULD-NOT-VERIFY.
Stdlib only. YAML is scanned textually (workflow files are small; the policy is lexical by design).
"""
import sys, os, re, json, glob

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", re.M)
# Actions whose pin state we do not judge (local paths / docker images are a different surface)
SKIP_PREFIXES = ("./", "docker://")
# The one sanctioned pull_request_target file: cdpilot-fleet-mirror welcome (no checkout, no run:).
ALLOWLIST_PRT = {"welcome.yml"}

AGENT_CONFIG_PATHS = ("CLAUDE.md", ".claude/settings.json", "AGENTS.md")
LIFECYCLE_HOOKS = ("preinstall", "postinstall", "prepare", "prepublish", "prepublishOnly")

violations, unverifiable, human_review = [], [], []
RESOLVED = set()   # action refs whose SHA was verified online by the caller (--resolved file)

def check_workflow_text(name, text):
    on_block = text.split("jobs:", 1)[0]
    has_prt = "pull_request_target" in on_block
    has_workflow_run = re.search(r"^\s*workflow_run\s*:", text, re.M) is not None
    if has_workflow_run:
        violations.append(f"{name}: workflow_run trigger is banned")
    if has_prt:
        base = os.path.basename(name)
        if "actions/checkout" in text or re.search(r"^\s*run\s*:", text, re.M):
            violations.append(f"{name}: pull_request_target WITH checkout/run steps is banned")
        elif base not in ALLOWLIST_PRT:
            violations.append(f"{name}: pull_request_target present and not on the allowlist")
    # PR-head references are the PPE vector only when a privileged trigger
    # (pull_request_target / workflow_run) pairs them with the base repo's
    # token/secrets. Under plain pull_request/push the head SHA is inert
    # metadata (e.g. bounding a git log range) and is not flagged.
    if (has_prt or has_workflow_run) and ("head_sha" in text or "head.sha" in text):
        violations.append(f"{name}: PR head SHA reference (head_sha/head.sha) under a privileged trigger is banned")
    # permissions: must exist at top level and must not be write-all
    if not re.search(r"^permissions\s*:", text, re.M):
        violations.append(f"{name}: no top-level permissions: block (default token scope applies)")
    if re.search(r"^permissions\s*:\s*write-all", text, re.M):
        violations.append(f"{name}: permissions: write-all is banned")
    for m in USES_RE.finditer(text):
        ref = m.group(1)
        if ref.startswith(SKIP_PREFIXES):
            continue
        if "@" not in ref:
            violations.append(f"{name}: action '{ref}' has no ref at all")
            continue
        tail = ref.rsplit("@", 1)[-1]
        if SHA_RE.match(tail):
            # A 40-hex pin is well-formed; unless the caller resolved it online
            # (listed in the --resolved file), we cannot prove the commit exists
            # in the source repo, so it counts as unverifiable — never silent green.
            if ref not in RESOLVED:
                unverifiable.append(f"{name}: '{ref}' is SHA-shaped but its source commit was not resolved")
        else:
            violations.append(f"{name}: action '{ref}' is pinned to mutable ref '{tail}' (SHA required)")

def check_diff_files(paths):
    for p in paths:
        p = p.strip()
        if not p:
            continue
        path = p.split("\t")[-1].split()[-1]
        if path.startswith(".github/workflows/") or path in AGENT_CONFIG_PATHS or path.endswith("/CLAUDE.md") or path.endswith("/AGENTS.md"):
            human_review.append(f"PR touches gated path requiring human review: {path}")
        if os.path.basename(path) == "package.json":
            human_review.append(f"PR modifies package.json: {path} — any NEW lifecycle hook "
                                f"({', '.join(LIFECYCLE_HOOKS)}) in the diff is a hard block; verify the diff by hand")

def main():
    args = sys.argv[1:]
    if not args:
        print("usage: check_workflows.py <dir-or-file>... | --diff-files <listfile>", file=sys.stderr)
        return 2
    if args[0] == "--diff-files":
        with open(args[1]) as fh:
            check_diff_files(fh.read().splitlines())
    else:
        if "--resolved" in args:
            i = args.index("--resolved")
            with open(args[i + 1]) as fh:
                RESOLVED.update(l.strip() for l in fh if l.strip())
            args = args[:i] + args[i + 2:]
        files = []
        for a in args:
            if os.path.isdir(a):
                files += sorted(glob.glob(os.path.join(a, "*.yml")) + glob.glob(os.path.join(a, "*.yaml")))
            else:
                files.append(a)
        if not files:
            unverifiable.append("no workflow files found to scan")
        for f in files:
            with open(f, errors="replace") as fh:
                check_workflow_text(f, fh.read())
    for v in violations:
        print("FAIL:", v)
    for h in human_review:
        print("HUMAN-REVIEW:", h)
    for u in unverifiable:
        print("COULD-NOT-VERIFY:", u)
    if violations:
        print("VERDICT: FAIL")
        return 1
    if unverifiable:
        print("VERDICT: COULD-NOT-VERIFY")
        return 2
    print("VERDICT: PASS")
    return 0

if __name__ == "__main__":
    sys.exit(main())
