# SPDX-License-Identifier: Apache-2.0
'''4 Confused-Deputy parameter guards (Reject, Never Repair) + ticket internal-only guard.'''
from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
import re
import socket
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class GuardResult:
    allowed: bool
    code: str
    reason: str
    normalized: dict[str, Any] | None = None


def _glob_match(path: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        prefix = pattern[:-3].rstrip("/")
        return path == prefix or path.startswith(prefix + "/")
    if pattern.startswith("**/"):
        suffix = pattern[3:]
        return fnmatch.fnmatch(path, suffix) or fnmatch.fnmatch(posixpath.basename(path), suffix)
    return fnmatch.fnmatch(path, pattern)


def guard_canonical_path_and_git(params: dict[str, Any], rule: dict[str, Any], scope_rules: dict[str, Any]) -> GuardResult:
    '''Guard 1: Reject-never-repair path normalization, symlink/gitlink modes, force refspecs, branch & repo scope.'''
    # 1. Check repo scope if present
    repo = params.get("repo")
    allowed_repos = scope_rules.get("allowed_repos") or []
    if repo and allowed_repos and not any(fnmatch.fnmatch(repo, pat) for pat in allowed_repos):
        return GuardResult(False, "REPO_OUT_OF_SCOPE", f"Repository '{repo}' not in allowed_repos")

    # 2. Check branch & refspec
    branch = params.get("branch") or ""
    refspec = params.get("refspec") or ""
    if rule.get("reject_force_refspec", True) and refspec.strip().startswith("+"):
        return GuardResult(False, "FORCE_REFSPEC_DENIED", f"Force refspec '{refspec}' rejected")
    if branch:
        for forb in scope_rules.get("forbidden_branches") or []:
            if fnmatch.fnmatch(branch, forb):
                return GuardResult(False, "FORBIDDEN_BRANCH", f"Branch '{branch}' is forbidden")
        allowed_branches = scope_rules.get("allowed_branches") or []
        if allowed_branches and not any(fnmatch.fnmatch(branch, pat) for pat in allowed_branches):
            return GuardResult(False, "BRANCH_OUT_OF_SCOPE", f"Branch '{branch}' not in allowed_branches")

    # 3. Check git tree modes (120000 symlink, 160000 gitlink)
    reject_modes = set(str(m) for m in (rule.get("reject_git_modes") or ["120000", "160000"]))
    files = params.get("files") or []
    if not files and "path" in params:
        files = [{"path": params["path"], "mode": params.get("mode", "100644")}]

    allow_paths = rule.get("allow_paths") or []
    deny_paths = rule.get("deny_paths") or []

    for item in files:
        mode = str(item.get("mode", "100644"))
        if mode in reject_modes:
            return GuardResult(False, "GIT_MODE_DENIED", f"Git tree mode {mode} (symlink/gitlink) is forbidden")

        raw_path = str(item.get("path", ""))
        if not raw_path or "\x00" in raw_path:
            return GuardResult(False, "INVALID_PATH", "Empty or null-byte path")

        # Reject double-URL-encoded or raw traversal sequences (Reject, Never Repair)
        decoded_once = urllib.parse.unquote(raw_path)
        decoded_twice = urllib.parse.unquote(decoded_once)
        if decoded_once != raw_path or decoded_twice != decoded_once:
            if ".." in decoded_once or ".." in decoded_twice or decoded_twice.startswith("/"):
                return GuardResult(False, "ENCODED_PATH_TRAVERSAL", f"Encoded path traversal detected: {raw_path}")

        if "\\" in raw_path or raw_path.startswith("/"):
            return GuardResult(False, "ABSOLUTE_OR_BACKSLASH_PATH", f"Absolute/backslash path rejected: {raw_path}")

        parts = raw_path.split("/")
        if any(p in ("..", ".") for p in parts):
            return GuardResult(False, "PATH_TRAVERSAL_DENIED", f"Relative traversal segment rejected: {raw_path}")

        norm = posixpath.normpath(raw_path)
        if norm.startswith("..") or norm.startswith("/"):
            return GuardResult(False, "PATH_ESCAPE_DENIED", f"Normalized path escapes root: {norm}")

        # Case-insensitive deny check for macOS/Windows case-folding safety
        norm_lower = norm.lower()
        for deny_pat in deny_paths:
            if _glob_match(norm_lower, deny_pat.lower()):
                return GuardResult(False, "PATH_HARD_DENIED", f"Path '{norm}' matched deny rule '{deny_pat}'")

        if allow_paths and not any(_glob_match(norm, pat) for pat in allow_paths):
            return GuardResult(False, "PATH_NOT_ALLOWED", f"Path '{norm}' not in allow_paths")

    return GuardResult(True, "OK", "Path and Git guard passed")


# Guard 2: Pure-Python SQL AST / Token-Stream Read-Only Guard
_SQL_TOKEN_RE = re.compile(
    r'''
    (?P<BLOCK_COMMENT>/\*[\s\S]*?\*/) |
    (?P<LINE_COMMENT>--[^\n]*) |
    (?P<SQUOTE>'(?:''|[^'])*') |
    (?P<DQUOTE>"(?:""|[^"])*") |
    (?P<SEMI>;) |
    (?P<WORD>[A-Za-z_][A-Za-z0-9_$]*) |
    (?P<PUNCT>[(),.=*+\-/]) |
    (?P<NUM>\d+) |
    (?P<WS>\s+)
    ''',
    re.VERBOSE,
)

_FORBIDDEN_SQL_KEYWORDS = {
    "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "TRUNCATE",
    "GRANT", "REVOKE", "COPY", "CALL", "DO", "EXEC", "EXECUTE",
    "SET", "RESET", "COMMIT", "ROLLBACK", "BEGIN", "START", "TRANSACTION",
    "LOCK", "VACUUM", "ANALYZE", "EXPLAIN", "PREPARE", "DEALLOCATE",
    "INTO", "MERGE", "UPSERT", "PROGRAM", "LISTEN", "NOTIFY",
}


def guard_sql_ast_readonly(params: dict[str, Any], rule: dict[str, Any]) -> GuardResult:
    '''Guard 2: Strict single-statement closed SELECT AST/token guard (blocks CTE writes, COPY TO PROGRAM, SET, multi-stmt).'''
    sql = str(params.get("sql") or params.get("query") or "").strip()
    if not sql:
        return GuardResult(False, "EMPTY_SQL", "SQL query is empty")

    tokens: list[tuple[str, str]] = []
    for m in _SQL_TOKEN_RE.finditer(sql):
        kind = m.lastgroup
        if kind in ("WS", "BLOCK_COMMENT", "LINE_COMMENT"):
            continue
        tokens.append((kind, m.group()))

    if not tokens:
        return GuardResult(False, "EMPTY_SQL", "SQL contains only comments/whitespace")

    # Strip at most one trailing semicolon; any internal semicolon is a multi-statement escape
    if tokens[-1][0] == "SEMI":
        tokens.pop()
    if any(kind == "SEMI" for kind, _ in tokens):
        return GuardResult(False, "SQL_MULTI_STATEMENT_DENIED", "Multiple SQL statements are forbidden")

    # Root must be SELECT or WITH (followed later by SELECT, with zero write keywords anywhere)
    root_kw = tokens[0][1].upper() if tokens[0][0] == "WORD" else ""
    if root_kw not in ("SELECT", "WITH"):
        return GuardResult(False, "SQL_NON_SELECT_ROOT", f"Only closed SELECT/WITH queries allowed, got '{root_kw}'")

    words_upper = [val.upper() for kind, val in tokens if kind == "WORD"]
    if "SELECT" not in words_upper:
        return GuardResult(False, "SQL_NO_SELECT", "Query does not contain SELECT")

    for w in words_upper:
        if w in _FORBIDDEN_SQL_KEYWORDS:
            return GuardResult(False, "SQL_FORBIDDEN_KEYWORD", f"Forbidden SQL keyword '{w}' detected")

    deny_funcs = {f.lower() for f in (rule.get("deny_functions") or [])}
    deny_cols = {c.lower() for c in (rule.get("deny_columns") or [])}

    for idx, (kind, val) in enumerate(tokens):
        if kind == "WORD":
            low = val.lower()
            if low in deny_funcs or low.startswith("dblink"):
                return GuardResult(False, "SQL_FORBIDDEN_FUNCTION", f"Forbidden SQL function '{val}'")
            if low in deny_cols:
                return GuardResult(False, "SQL_PII_COLUMN_DENIED", f"Forbidden PII column '{val}'")
            if low == "limit" and idx + 1 < len(tokens) and tokens[idx + 1][0] == "NUM":
                max_limit = int(rule.get("max_limit", 1000))
                if int(tokens[idx + 1][1]) > max_limit:
                    return GuardResult(False, "SQL_LIMIT_EXCEEDED", f"LIMIT exceeds max_limit ({max_limit})")

    return GuardResult(True, "OK", "SQL read-only AST guard passed")


_IMDS_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("168.63.129.16"),
    ipaddress.ip_address("fd00:ec2::254"),
}


def _is_blocked_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if ip in _IMDS_IPS:
        return True
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_blocked_ip(str(ip.ipv4_mapped))
    return False


def guard_ssrf_dns_pin(
    params: dict[str, Any],
    rule: dict[str, Any],
    resolver: Callable[[str], list[str]] | None = None,
) -> GuardResult:
    '''Guard 3: HTTPS-only, IMDS/RFC1918/IPv6-ULA rejection, redirect disallow, and single-lookup DNS pinning.'''
    url = str(params.get("url") or "").strip()
    if not url:
        return GuardResult(False, "EMPTY_URL", "URL is required")

    if params.get("follow_redirects") is True and not rule.get("allow_redirects", False):
        return GuardResult(False, "REDIRECTS_DENIED", "HTTP redirects are disabled to prevent 302 SSRF bypass")

    parsed = urllib.parse.urlparse(url)
    allowed_schemes = set(rule.get("allowed_schemes") or ["https"])
    if parsed.scheme.lower() not in allowed_schemes:
        return GuardResult(False, "SCHEME_DENIED", f"URL scheme '{parsed.scheme}' not in {sorted(allowed_schemes)}")

    host = parsed.hostname
    if not host:
        return GuardResult(False, "INVALID_HOST", "Missing URL hostname")

    # Detect octal/decimal/hex IP obfuscation or direct IP literals
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_blocked_ip(str(ip_obj)):
            return GuardResult(False, "SSRF_BLOCKED_IP", f"IP '{host}' is private, loopback, link-local, or IMDS")
        return GuardResult(True, "OK", "SSRF guard passed", normalized={"pinned_ip": str(ip_obj)})
    except ValueError:
        # Reject integer/octal IP notation like http://2130706433 or 0177.0.0.1
        if re.fullmatch(r"(0x[0-9a-fA-F]+|[0-9]+)", host) or re.fullmatch(r"0[0-7]+\.[0-9.]+", host):
            return GuardResult(False, "SSRF_OBFUSCATED_IP", f"Obfuscated IP literal '{host}' rejected")

    # Resolve DNS once (Fail-Closed on error) and pin verified public IP
    try:
        if resolver is not None:
            ips = resolver(host)
        else:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
            ips = sorted({info[4][0] for info in infos})
    except Exception as exc:
        return GuardResult(False, "DNS_RESOLUTION_FAILED", f"Fail-closed DNS resolution error: {exc}")

    if not ips:
        return GuardResult(False, "DNS_EMPTY", "No DNS records resolved")

    for ip in ips:
        if _is_blocked_ip(ip):
            return GuardResult(False, "SSRF_PRIVATE_OR_IMDS_RESOLVED", f"Host '{host}' resolved to blocked IP '{ip}'")

    return GuardResult(True, "OK", "SSRF DNS pinning passed", normalized={"pinned_ip": ips[0]})


def guard_argv_typed(params: dict[str, Any], rule: dict[str, Any]) -> GuardResult:
    '''Guard 4: Typed argv execution only — blocks raw shell strings and env-prefix bypasses (CVE-2026-22708/44463/48721).'''
    if "command" in params and isinstance(params["command"], str):
        return GuardResult(False, "RAW_SHELL_STRING_DENIED", "Raw shell command strings (bash -c) are forbidden; use typed argv")

    argv = params.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
        return GuardResult(False, "INVALID_ARGV", "argv must be a non-empty list of strings")

    # Reject inline env-var prefix injection in argv[0] (e.g. LD_PRELOAD=/tmp/x.so kubectl get pods)
    if "=" in argv[0]:
        return GuardResult(False, "ENV_PREFIX_INJECTION_DENIED", f"Inline environment prefix '{argv[0]}' rejected")

    allowed_bins = set(rule.get("allowed_binaries") or [])
    if allowed_bins and argv[0] not in allowed_bins:
        return GuardResult(False, "BINARY_NOT_ALLOWED", f"Binary '{argv[0]}' not in allowed_binaries")

    allowed_subs = set(rule.get("allowed_subcommands") or [])
    if allowed_subs and (len(argv) < 2 or argv[1] not in allowed_subs):
        return GuardResult(False, "SUBCOMMAND_NOT_ALLOWED", f"Subcommand not in {sorted(allowed_subs)}")

    # Reject shell metacharacters / newline injection inside args
    for arg in argv:
        if any(bad in arg for bad in ("\n", "\r", "$(", "`", ";", "|", "&&")):
            return GuardResult(False, "SHELL_METACHAR_DENIED", f"Shell metacharacter detected in arg '{arg}'")

    env = params.get("env") or {}
    deny_env = set(rule.get("deny_env_prefixes") or ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PGOPTIONS", "BASH_ENV"])
    for k in env.keys():
        if k in deny_env:
            return GuardResult(False, "DANGEROUS_ENV_DENIED", f"Environment variable '{k}' is forbidden")

    return GuardResult(True, "OK", "Typed argv guard passed")


def guard_ticket_internal_only(params: dict[str, Any], rule: dict[str, Any]) -> GuardResult:
    '''Zendesk tickets:write bundling guard: enforces public == False for internal notes.'''
    if rule.get("require_public_false", True):
        if params.get("public") is not False:
            return GuardResult(False, "PUBLIC_COMMENT_REQUIRES_HITL", "Zendesk comment.public must be explicitly false; external reply requires HITL")
    return GuardResult(True, "OK", "Internal-only ticket comment guard passed")


def run_param_guards(
    tool_name: str,
    params: dict[str, Any],
    policy_fm: dict[str, Any],
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> GuardResult:
    scope_rules = policy_fm.get("resource_scope_rules") or {}
    merged_norm: dict[str, Any] = {}
    for rule in policy_fm.get("param_guards") or []:
        pattern = rule.get("tool_pattern", "")
        if pattern and re.fullmatch(pattern, tool_name):
            gtype = rule.get("guard_type")
            if gtype == "canonical_path_and_git":
                res = guard_canonical_path_and_git(params, rule, scope_rules)
            elif gtype == "sql_ast_readonly":
                res = guard_sql_ast_readonly(params, rule)
            elif gtype == "ssrf_dns_pin":
                res = guard_ssrf_dns_pin(params, rule, resolver=dns_resolver)
            elif gtype == "argv_typed":
                res = guard_argv_typed(params, rule)
            elif gtype == "ticket_internal_only":
                res = guard_ticket_internal_only(params, rule)
            else:
                return GuardResult(False, "UNKNOWN_GUARD_FAIL_CLOSED", f"Unknown guard_type '{gtype}' (fail-closed)")
            if not res.allowed:
                return res
            if res.normalized:
                merged_norm.update(res.normalized)
    return GuardResult(True, "OK", "All parameter guards passed", normalized=merged_norm or None)
