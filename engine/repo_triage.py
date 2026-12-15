#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read-only deterministic static triage for local repository copies.

The tool reads files and parses `.git` metadata directly as plain files. It
never executes repository code, hooks, or scripts, never writes inside the
target repository, and never contacts the network.

Usage:
    python repo_triage.py scan <path> [--json] [--out PATH]
                                    [--max-files N] [--max-file-bytes N]

Exit codes:
    0 CLEAN          no known patterns within the reported coverage
    1 INCONCLUSIVE   medium finding, incomplete coverage, or missing SHA
    3 SUSPICIOUS     at least one high finding
    2                argument, path, or --out error
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import sanitize_untrusted as su

SCHEMA = "openbot.repo_triage.v1"
VERSION = "1.0.0"
DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_FILE_BYTES = 1_000_000
EVIDENCE_MAX_CHARS = 240
PER_FILE_RULE_LIMIT = 20
BINARY_PREFIX_LIMIT = 8192
GIT_CONFIG_LIMIT = 1024 * 1024
GIT_REF_LIMIT = 1024
GIT_HEAD_LIMIT = 4096

IGNORED_DIRS = [
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "site-packages",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".next",
    "coverage",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
]
IGNORED_DIR_SET = set(IGNORED_DIRS)

SEVERITY_RANK = {"high": 4, "medium": 3, "low": 2, "info": 1}
REASON_KEYS = ("sensitive", "binary", "symlink", "special", "unreadable")
EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")
EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".msi", ".jar"}

SENSITIVE_FILE_NAMES = set(su.SENSITIVE_FILE_NAMES) | {
    "cookies.sqlite",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
}
SENSITIVE_FILE_SUFFIXES = tuple(su.SENSITIVE_FILE_SUFFIXES)

AGENT_RULE_BASENAMES = {
    "agents.md",
    "claude.md",
    ".cursorrules",
    "copilot-instructions.md",
    "gemini.md",
    ".mcp.json",
}
AGENT_RULE_CONFIG_PATTERNS = (
    re.compile(r"(?:^|/)\.claude/settings(?:\.local)?\.json$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.cursor/rules/[^/]+\.(?:mdc|md)$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.gemini/settings\.json$", re.IGNORECASE),
)
PRE_COMMIT_NAMES = {".pre-commit-config.yaml", ".pre-commit-config.yml"}

NOTICE = (
    "Static triage only. CLEAN means no known patterns were found within the "
    "reported coverage and limits; it is not a security guarantee. Repository "
    "code and hooks were not executed. 未发现已知模式不等于安全保证。"
)

SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
WHITESPACE_RE = re.compile(r"\s+")

CI_PR_TARGET_RE = re.compile(r"pull_request_target", re.IGNORECASE)
CI_WORKFLOW_RUN_RE = re.compile(r"\bworkflow_run\b", re.IGNORECASE)
CI_WRITE_ALL_RE = re.compile(r"\bwrite-all\b", re.IGNORECASE)
CI_SECRETS_RE = re.compile(
    r"(?:\bsecrets\s*\.\s*[A-Za-z_][A-Za-z0-9_-]*\b"
    r"|\bsecrets\s*:\s*inherit\b"
    r"|\$\{\{[^}\n]*\bsecrets\b[^}\n]*\}\})",
    re.IGNORECASE,
)
CI_PR_HEAD_RE = re.compile(
    r"(?:github\.event\.pull_request\.head|github\.head_ref)", re.IGNORECASE
)

LINE_RULES = [
    (
        "curl_pipe_shell",
        "high",
        "download_execute",
        re.compile(
            r"\bcurl\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:bash|sh|zsh|ash|dash)\b"
            r"|\b(?:bash|sh|zsh|ash|dash)\s+<\(\s*curl\b[^\n)]{0,300}\)",
            re.IGNORECASE,
        ),
        "curl output piped to a shell",
    ),
    (
        "wget_pipe_shell",
        "high",
        "download_execute",
        re.compile(
            r"\bwget\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:bash|sh|zsh|ash|dash)\b",
            re.IGNORECASE,
        ),
        "wget output piped to a shell",
    ),
    (
        "powershell_download_exec",
        "high",
        "download_execute",
        re.compile(
            r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b"
            r"[^\n|]{0,300}\|\s*(?:iex|invoke-expression)\b"
            r"|\b(?:iex|invoke-expression)\b[^\n]{0,120}\b"
            r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b",
            re.IGNORECASE,
        ),
        "PowerShell download executed in memory",
    ),
    (
        "base64_pipe_shell",
        "high",
        "download_execute",
        re.compile(
            r"\bbase64\b[^\n|]{0,120}\s(?:-d|--decode)\b"
            r"[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:bash|sh|zsh|ash|dash)\b",
            re.IGNORECASE,
        ),
        "base64-decoded data piped to a shell",
    ),
    (
        "powershell_encoded",
        "high",
        "download_execute",
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}?"
            r"\s-(?:encodedcommand|enc)\b",
            re.IGNORECASE,
        ),
        "PowerShell encoded command parameter present",
    ),
]


class _GitError(Exception):
    """Short deterministic error while parsing git metadata."""


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _is_hidden_codepoint(codepoint: int) -> bool:
    return codepoint in su.HIDDEN_CODEPOINTS or 0xE0000 <= codepoint <= 0xE007F


def _strip_hidden_keep_lines(text: str) -> str:
    out: list[str] = []
    for char in text:
        if char in "\n\r\t" or not _is_hidden_codepoint(ord(char)):
            out.append(char)
    return "".join(out)


def _evidence(text: Any) -> str:
    prefix = "[untrusted] "
    chars: list[str] = []
    for char in str(text):
        if _is_hidden_codepoint(ord(char)):
            chars.append(" ")
        else:
            chars.append(char)
    cleaned = CONTROL_RE.sub(" ", "".join(chars))
    cleaned = WHITESPACE_RE.sub(" ", cleaned).strip()
    if not cleaned:
        cleaned = "(empty)"
    max_payload = EVIDENCE_MAX_CHARS - len(prefix)
    if len(cleaned) > max_payload:
        cleaned = cleaned[: max_payload - 3].rstrip() + "..."
    return prefix + cleaned


def _line_of(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def _is_link_like(path: str) -> bool:
    try:
        if os.path.islink(path):
            return True
    except OSError:
        pass
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        try:
            if isjunction(path):
                return True
        except OSError:
            pass
    return False


def _is_sensitive_filename(name: str) -> bool:
    lower = name.lower()
    if lower.endswith(EXAMPLE_SUFFIXES):
        return False
    if lower == ".env" or lower.startswith(".env."):
        return True
    if lower in SENSITIVE_FILE_NAMES:
        return True
    if lower.endswith(SENSITIVE_FILE_SUFFIXES):
        return True
    return False


def _is_agent_rule_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    basename = lower.rsplit("/", 1)[-1]
    if basename in AGENT_RULE_BASENAMES:
        return True
    for pattern in AGENT_RULE_CONFIG_PATTERNS:
        if pattern.search(lower):
            return True
    return False


def _is_github_workflow(rel_path: str) -> bool:
    lower = rel_path.lower()
    return "/.github/workflows/" in "/" + lower and lower.endswith((".yml", ".yaml"))


def _is_husky_hook(rel_path: str) -> bool:
    lower = rel_path.lower()
    marker = "/.husky/"
    full = "/" + lower
    index = full.find(marker)
    if index == -1:
        return False
    rest = full[index + len(marker):]
    if rest.startswith("_/"):
        return False
    basename = rest.rsplit("/", 1)[-1]
    if basename.endswith(".sample"):
        return False
    if basename.startswith("readme"):
        return False
    if basename == ".gitignore":
        return False
    return True


def _is_git_hook_rel(rel_path: str) -> bool:
    lower = rel_path.lower()
    full = "/" + lower
    if "/.git/hooks/" not in full and not lower.startswith(".git/hooks/"):
        return False
    basename = lower.rsplit("/", 1)[-1]
    return not basename.endswith(".sample")


def _is_key_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    basename = lower.rsplit("/", 1)[-1]
    if _is_agent_rule_file(rel_path):
        return True
    if basename == "package.json":
        return True
    if lower in PRE_COMMIT_NAMES:
        return True
    if _is_husky_hook(rel_path):
        return True
    if _is_github_workflow(rel_path):
        return True
    if lower == ".git/config" or _is_git_hook_rel(rel_path):
        return True
    return False


def _append_unique(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)


def _magic_label(prefix: bytes) -> str | None:
    if prefix.startswith(b"\x7fELF"):
        return "ELF"
    if len(prefix) >= 4 and prefix[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    }:
        return "Mach-O"
    if prefix.startswith(b"MZ") and b"\x00" in prefix:
        return "PE"
    return None


def _is_obvious_binary(prefix: bytes) -> bool:
    if b"\x00" in prefix:
        return True
    return prefix.startswith(
        (
            b"\x89PNG\r\n\x1a\n",
            b"\xff\xd8\xff",
            b"GIF87a",
            b"GIF89a",
            b"%PDF-",
            b"PK\x03\x04",
            b"PK\x05\x06",
            b"PK\x07\x08",
            b"\x1f\x8b",
            b"7z\xbc\xaf\x27\x1c",
            b"Rar!\x1a\x07",
        )
    )


def _read_regular_limited(path: str, limit: int) -> bytes:
    st = os.lstat(path)
    if (
        stat.S_ISLNK(st.st_mode)
        or _is_link_like(path)
        or not stat.S_ISREG(st.st_mode)
    ):
        raise OSError("not a regular file")
    with open(path, "rb") as handle:
        return handle.read(limit)


def _strip_yaml_comment(line: str) -> str:
    out: list[str] = []
    quote: str | None = None
    for index, char in enumerate(line):
        if quote is not None:
            out.append(char)
            if char == quote:
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
            out.append(char)
            continue
        if char == "#" and (index == 0 or line[index - 1].isspace()):
            break
        out.append(char)
    return "".join(out)


def _parse_git_config_value(raw: str) -> str:
    out: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(raw):
        char = raw[index]
        if quote is not None:
            if char == "\\" and index + 1 < len(raw):
                out.append(raw[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
                index += 1
                continue
            out.append(char)
            index += 1
            continue
        if char in ('"', "'"):
            quote = char
            index += 1
            continue
        if char in ("#", ";") and (index == 0 or raw[index - 1].isspace()):
            break
        out.append(char)
        index += 1
    return "".join(out).strip()


def _find_key_line(text: str, key: str) -> int:
    pattern = re.compile(r'"' + re.escape(key) + r'"\s*:')
    for index, line in enumerate(text.split("\n"), start=1):
        if pattern.search(line):
            return index
    return 1


class _Findings:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self._counts: dict[tuple[str, str], int] = {}

    def add(
        self,
        rule: str,
        severity: str,
        category: str,
        path: str,
        line: int,
        message: str,
        evidence: Any,
    ) -> None:
        key = (path, rule)
        count = self._counts.get(key, 0)
        if count >= PER_FILE_RULE_LIMIT:
            return
        self._counts[key] = count + 1
        self.items.append(
            {
                "rule": rule,
                "severity": severity,
                "category": category,
                "path": path,
                "line": int(line) if line and line > 0 else 1,
                "message": message,
                "evidence": _evidence(evidence),
            }
        )

    def finalize(self) -> list[dict[str, Any]]:
        ordered = sorted(
            self.items,
            key=lambda item: (
                -SEVERITY_RANK.get(item["severity"], 0),
                item["path"],
                item["line"],
                item["rule"],
                item["evidence"],
            ),
        )
        seen: set[tuple[Any, ...]] = set()
        result: list[dict[str, Any]] = []
        for item in ordered:
            key = (
                item["rule"],
                item["severity"],
                item["category"],
                item["path"],
                item["line"],
                item["message"],
                item["evidence"],
            )
            if key in seen:
                continue
            seen.add(key)
            result.append(item)
        return result


class _Scan:
    def __init__(self, root: Path, max_files: int, max_file_bytes: int) -> None:
        self.root = root
        self.max_files = max_files
        self.max_file_bytes = max_file_bytes
        self.findings = _Findings()
        self.files_seen = 0
        self.files_scanned = 0
        self.skipped_by_reason = {key: 0 for key in REASON_KEYS}
        self.skipped_dirs: list[dict[str, str]] = []
        self.bytes_read = 0
        self.truncated_files: list[dict[str, Any]] = []
        self.unreadable_files: list[dict[str, str]] = []
        self.unreadable_dirs: list[dict[str, str]] = []
        self.key_files_truncated: list[str] = []
        self.key_files_unreadable: list[str] = []
        self.file_limit_reached = False
        self._stop = False
        self.commit_sha: str | None = None
        self.git: dict[str, Any] = {
            "present": False,
            "commit_sha": None,
            "source": None,
            "error": None,
        }
        self._internal_gitdir: Path | None = None

    # ---- main entry -----------------------------------------------------
    def run(self) -> tuple[dict[str, Any], int]:
        self._inspect_git()
        self._walk()
        findings = self.findings.finalize()
        counts = {"total": len(findings), "high": 0, "medium": 0, "low": 0, "info": 0}
        for item in findings:
            counts[item["severity"]] = counts.get(item["severity"], 0) + 1
        files_skipped = sum(self.skipped_by_reason.values())
        limits_hit = bool(
            self.file_limit_reached
            or self.truncated_files
            or self.unreadable_files
            or self.unreadable_dirs
        )
        complete = bool(
            not limits_hit
            and not self.key_files_truncated
            and not self.key_files_unreadable
            and self.commit_sha is not None
        )
        coverage = {
            "files_seen": self.files_seen,
            "files_scanned": self.files_scanned,
            "files_skipped": files_skipped,
            "skipped_by_reason": dict(self.skipped_by_reason),
            "skipped_dirs": list(self.skipped_dirs),
            "bytes_read": self.bytes_read,
            "truncated_files": list(self.truncated_files),
            "unreadable_files": list(self.unreadable_files),
            "unreadable_dirs": list(self.unreadable_dirs),
            "key_files_truncated": list(self.key_files_truncated),
            "key_files_unreadable": list(self.key_files_unreadable),
            "file_limit_reached": self.file_limit_reached,
            "limits_hit": limits_hit,
            "complete": complete,
            "git": dict(self.git),
        }
        if counts["high"] > 0:
            verdict = "SUSPICIOUS"
            exit_code = 3
        elif counts["medium"] > 0 or not complete or self.commit_sha is None:
            verdict = "INCONCLUSIVE"
            exit_code = 1
        else:
            verdict = "CLEAN"
            exit_code = 0
        report = {
            "schema": SCHEMA,
            "version": VERSION,
            "target": str(self.root),
            "commit_sha": self.commit_sha,
            "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "verdict": verdict,
            "counts": counts,
            "coverage": coverage,
            "findings": findings,
            "limits": {
                "max_files": self.max_files,
                "max_file_bytes": self.max_file_bytes,
                "evidence_max_chars": EVIDENCE_MAX_CHARS,
                "ignored_dirs": list(IGNORED_DIRS),
                "read_only": True,
                "repo_code_executed": False,
                "notice": NOTICE,
            },
        }
        return report, exit_code

    # ---- traversal ------------------------------------------------------
    def _take_candidate(self) -> bool:
        if self.files_seen >= self.max_files:
            self.file_limit_reached = True
            self._stop = True
            return False
        self.files_seen += 1
        return True

    def _walk(self) -> None:
        root_str = str(self.root)
        stack: list[tuple[str, str]] = [(root_str, "")]
        while stack and not self._stop:
            abs_dir, rel_dir = stack.pop()
            try:
                with os.scandir(abs_dir) as iterator:
                    entries = sorted(iterator, key=lambda entry: entry.name)
            except OSError as exc:
                self.unreadable_dirs.append(
                    {"path": rel_dir or ".", "error": type(exc).__name__}
                )
                continue
            dirs_to_push: list[tuple[str, str]] = []
            for entry in entries:
                if self._stop:
                    break
                name = entry.name
                rel = f"{rel_dir}/{name}" if rel_dir else name
                abs_path = str(entry.path)
                if not rel_dir and name == ".git":
                    # Recorded by _inspect_git; never traversed as regular content.
                    continue
                if _is_link_like(abs_path):
                    if not self._take_candidate():
                        break
                    self._handle_link(abs_path, rel)
                    continue
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError as exc:
                    if not self._take_candidate():
                        break
                    self._record_unreadable_file(rel, exc)
                    continue
                if is_dir:
                    if name in IGNORED_DIR_SET:
                        self.skipped_dirs.append({"path": rel, "reason": "ignored_dir"})
                        continue
                    if self._internal_gitdir is not None:
                        try:
                            if Path(abs_path).resolve(strict=False) == self._internal_gitdir:
                                self.skipped_dirs.append(
                                    {"path": rel, "reason": "git_metadata_limited"}
                                )
                                continue
                        except (OSError, RuntimeError, ValueError):
                            pass
                    dirs_to_push.append((abs_path, rel))
                    continue
                if not self._take_candidate():
                    break
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    self._record_unreadable_file(rel, exc)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    self.skipped_by_reason["special"] += 1
                    continue
                self._handle_regular(abs_path, rel, name, st)
            for item in reversed(dirs_to_push):
                stack.append(item)

    def _handle_link(self, abs_path: str, rel: str) -> None:
        self.skipped_by_reason["symlink"] += 1
        try:
            resolved = Path(abs_path).resolve(strict=False)
        except (OSError, RuntimeError, ValueError) as exc:
            raw_target = ""
            try:
                raw_target = os.readlink(abs_path)
            except OSError:
                pass
            detail = raw_target or type(exc).__name__
            self.findings.add(
                "external_symlink",
                "high",
                "filesystem",
                rel,
                1,
                "link target could not be resolved safely",
                f"link target could not be resolved: {detail}",
            )
            return
        if not _is_within(resolved, self.root):
            self.findings.add(
                "external_symlink",
                "high",
                "filesystem",
                rel,
                1,
                "symbolic link or junction points outside repository",
                f"link target outside repository: {resolved}",
            )

    def _record_unreadable_file(self, rel: str, exc: BaseException) -> None:
        self.unreadable_files.append({"path": rel, "error": type(exc).__name__})
        self.skipped_by_reason["unreadable"] += 1
        if _is_key_file(rel):
            _append_unique(self.key_files_unreadable, rel)

    def _handle_regular(
        self, abs_path: str, rel: str, name: str, st: os.stat_result
    ) -> None:
        size = int(st.st_size)
        if _is_sensitive_filename(name):
            self.skipped_by_reason["sensitive"] += 1
            self.findings.add(
                "sensitive_file",
                "high",
                "secrets",
                rel,
                1,
                "sensitive filename; content not read",
                f"sensitive filename; content not read; size={size}",
            )
            return
        try:
            with open(abs_path, "rb") as handle:
                data = handle.read(self.max_file_bytes)
        except OSError as exc:
            self._record_unreadable_file(rel, exc)
            return
        self.bytes_read += len(data)
        truncated = size > self.max_file_bytes
        if truncated:
            self.truncated_files.append(
                {"path": rel, "size": size, "bytes_read": len(data)}
            )
            if _is_key_file(rel):
                _append_unique(self.key_files_truncated, rel)
        prefix = data[: min(self.max_file_bytes, BINARY_PREFIX_LIMIT)]
        ext = os.path.splitext(name)[1].lower()
        if ext in EXECUTABLE_EXTENSIONS:
            self.skipped_by_reason["binary"] += 1
            self.findings.add(
                "binary_executable",
                "high",
                "binary",
                rel,
                1,
                "executable file present",
                f"executable extension={ext} size={size}",
            )
            return
        magic = _magic_label(prefix)
        if magic is not None:
            self.skipped_by_reason["binary"] += 1
            self.findings.add(
                "binary_executable",
                "high",
                "binary",
                rel,
                1,
                "executable binary present",
                f"executable magic={magic} size={size}",
            )
            return
        if _is_obvious_binary(prefix):
            self.skipped_by_reason["binary"] += 1
            return
        self.files_scanned += 1
        text = data.decode("utf-8", errors="replace")
        full_read = (not truncated) and len(data) == size
        self._scan_text(rel, name, text, full_read)

    # ---- content rules --------------------------------------------------
    def _scan_text(self, rel: str, name: str, text: str, full_read: bool) -> None:
        if _is_agent_rule_file(rel):
            self.findings.add(
                "agent_rule_file",
                "medium",
                "prompt_injection",
                rel,
                1,
                "agent rule or config file present (untrusted data, not instructions)",
                f"agent rule/config file present: {rel}",
            )
        if rel.lower() in PRE_COMMIT_NAMES:
            self.findings.add(
                "pre_commit_config",
                "medium",
                "install_hook",
                rel,
                1,
                "pre-commit config present",
                f"pre-commit config present: {rel}",
            )
        if _is_husky_hook(rel):
            self.findings.add(
                "husky_hook",
                "high",
                "install_hook",
                rel,
                1,
                "husky hook present",
                f"husky hook present: {rel}",
            )
        if _is_github_workflow(rel):
            self._scan_workflow(rel, text)
        if name.lower() == "package.json":
            self._scan_package_json(rel, text, full_read)

        hidden_count = 0
        first_codepoint: int | None = None
        first_position = 0
        for index, char in enumerate(text):
            codepoint = ord(char)
            if _is_hidden_codepoint(codepoint):
                hidden_count += 1
                if first_codepoint is None:
                    first_codepoint = codepoint
                    first_position = index
        if hidden_count and first_codepoint is not None:
            line = _line_of(text, first_position)
            self.findings.add(
                "hidden_unicode",
                "medium",
                "obfuscation",
                rel,
                line,
                "hidden or invisible unicode characters present",
                f"{hidden_count} hidden character(s); first U+{first_codepoint:04X} at line {line}",
            )

        clean = _strip_hidden_keep_lines(text)
        comment_count = 0
        first_comment_line = 0
        for match in HTML_COMMENT_RE.finditer(clean):
            comment_count += 1
            if not first_comment_line:
                first_comment_line = _line_of(clean, match.start())
        if comment_count:
            self.findings.add(
                "html_comment",
                "medium",
                "obfuscation",
                rel,
                first_comment_line or 1,
                "HTML comment present",
                f"{comment_count} HTML comment(s) present; first at line {first_comment_line or 1}",
            )

        for index, raw_line in enumerate(clean.split("\n"), start=1):
            line = raw_line.rstrip("\r")
            for rule, severity, category, pattern, message in LINE_RULES:
                if pattern.search(line):
                    self.findings.add(rule, severity, category, rel, index, message, line)

        self._scan_with_sanitizer(rel, clean)

    def _scan_with_sanitizer(self, rel: str, clean_text: str) -> None:
        normalized = unicodedata.normalize("NFKC", clean_text)
        passes = [clean_text]
        if normalized != clean_text:
            passes.append(normalized)
        seen: set[tuple[str, int, str]] = set()
        for pass_text in passes:
            for finding in su.scan_text(pass_text):
                if finding.rule in ("url", "agent_instruction_file"):
                    continue
                key = (finding.rule, finding.line, finding.excerpt)
                if key in seen:
                    continue
                seen.add(key)
                category = (
                    "obfuscation"
                    if finding.rule in ("encoded_instruction", "encoded_payload")
                    else "prompt_injection"
                )
                message = (
                    "encoded instruction or payload detected"
                    if finding.rule in ("encoded_instruction", "encoded_payload")
                    else "instruction-like text detected"
                )
                self.findings.add(
                    finding.rule,
                    finding.severity,
                    category,
                    rel,
                    finding.line,
                    message,
                    finding.excerpt,
                )

    def _scan_package_json(self, rel: str, text: str, full_read: bool) -> None:
        if not full_read:
            return
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            message = getattr(exc, "msg", str(exc))
            self.findings.add(
                "package_json_invalid",
                "medium",
                "config",
                rel,
                int(getattr(exc, "lineno", 1) or 1),
                "package.json is not valid JSON",
                f"package.json is not valid JSON: JSONDecodeError: {message}",
            )
            return
        if not isinstance(data, dict):
            return
        scripts = data.get("scripts")
        if not isinstance(scripts, dict):
            return
        for key, value in scripts.items():
            if not isinstance(key, str):
                continue
            if key not in ("preinstall", "install", "postinstall", "prepare"):
                continue
            if not isinstance(value, str) or not value.strip():
                continue
            severity = "medium" if key == "prepare" else "high"
            line = _find_key_line(text, key)
            self.findings.add(
                "package_lifecycle_hook",
                severity,
                "install_hook",
                rel,
                line,
                f"package.json lifecycle script present: {key}",
                f"package.json scripts.{key}={value}",
            )

    def _scan_workflow(self, rel: str, text: str) -> None:
        code_lines: list[tuple[int, str]] = []
        for index, raw_line in enumerate(text.split("\n"), start=1):
            code = _strip_yaml_comment(raw_line.rstrip("\r")).strip()
            code_lines.append((index, code))
        has_privileged_trigger = False
        for index, code in code_lines:
            if not code:
                continue
            if CI_PR_TARGET_RE.search(code):
                self.findings.add(
                    "ci_pull_request_target",
                    "high",
                    "ci",
                    rel,
                    index,
                    "privileged pull_request_target trigger present",
                    code,
                )
                has_privileged_trigger = True
            if CI_WORKFLOW_RUN_RE.search(code):
                self.findings.add(
                    "ci_workflow_run",
                    "high",
                    "ci",
                    rel,
                    index,
                    "workflow_run trigger present",
                    code,
                )
                has_privileged_trigger = True
            if CI_WRITE_ALL_RE.search(code):
                self.findings.add(
                    "ci_write_all",
                    "high",
                    "ci",
                    rel,
                    index,
                    "workflow permissions write-all present",
                    code,
                )
            if CI_SECRETS_RE.search(code):
                self.findings.add(
                    "ci_secrets",
                    "medium",
                    "ci",
                    rel,
                    index,
                    "workflow references secrets",
                    code,
                )
        if has_privileged_trigger:
            for index, code in code_lines:
                if code and CI_PR_HEAD_RE.search(code):
                    self.findings.add(
                        "ci_privileged_pr_checkout",
                        "high",
                        "ci",
                        rel,
                        index,
                        "privileged trigger combined with untrusted PR ref",
                        code,
                    )

    # ---- git metadata (plain file parsing only) ------------------------
    def _inspect_git(self) -> None:
        root = self.root
        git_path = os.path.join(str(root), ".git")
        try:
            st = os.lstat(git_path)
        except FileNotFoundError:
            self.git = {
                "present": False,
                "commit_sha": None,
                "source": None,
                "error": "not a git repository",
            }
            return
        except OSError as exc:
            self.git = {
                "present": False,
                "commit_sha": None,
                "source": None,
                "error": f"cannot inspect .git: {type(exc).__name__}",
            }
            return
        self.skipped_dirs.append({"path": ".git", "reason": "git_metadata_limited"})
        if _is_link_like(git_path):
            self._check_git_link(git_path)
            self.git = {
                "present": False,
                "commit_sha": None,
                "source": None,
                "error": "git directory is a link; not followed",
            }
            return
        gitdir_path: Path | None = None
        if stat.S_ISDIR(st.st_mode):
            gitdir_path = root / ".git"
        elif stat.S_ISREG(st.st_mode):
            try:
                raw = _read_regular_limited(git_path, GIT_HEAD_LIMIT)
                text = raw.decode("utf-8", errors="replace")
                gitdir_value: str | None = None
                for line in text.splitlines():
                    match = re.match(r"^\s*gitdir:\s*(.+?)\s*$", line, re.IGNORECASE)
                    if match:
                        gitdir_value = match.group(1).strip()
                        break
                if not gitdir_value:
                    raise ValueError("missing gitdir line")
                if os.path.isabs(gitdir_value):
                    lexical = Path(os.path.abspath(os.path.normpath(gitdir_value)))
                else:
                    lexical = Path(
                        os.path.abspath(
                            os.path.normpath(os.path.join(str(root), gitdir_value))
                        )
                    )
                if not _is_within(lexical, root):
                    raise ValueError("gitdir outside repository")
                if _is_link_like(str(lexical)):
                    raise ValueError("gitdir is a link")
                if not lexical.is_dir():
                    raise ValueError("gitdir is not a directory")
                resolved = lexical.resolve(strict=False)
                if not _is_within(resolved, root) or resolved != lexical:
                    raise ValueError("gitdir resolution escapes or follows links")
                gitdir_path = resolved
                if gitdir_path != (root / ".git"):
                    self._internal_gitdir = gitdir_path
            except Exception as exc:
                self.git = {
                    "present": False,
                    "commit_sha": None,
                    "source": None,
                    "error": f"invalid .git file: {type(exc).__name__}",
                }
                return
        else:
            self.git = {
                "present": False,
                "commit_sha": None,
                "source": None,
                "error": "git path is not a directory",
            }
            return
        if gitdir_path is None:
            self.git = {
                "present": False,
                "commit_sha": None,
                "source": None,
                "error": "git directory unavailable",
            }
            return
        base_rel = gitdir_path.relative_to(root).as_posix()
        self._inspect_git_config(gitdir_path, base_rel)
        self._inspect_git_hooks(gitdir_path, base_rel)
        self._resolve_git_head(gitdir_path)

    def _check_git_link(self, git_path: str) -> None:
        try:
            resolved = Path(git_path).resolve(strict=False)
        except (OSError, RuntimeError, ValueError) as exc:
            self.findings.add(
                "external_symlink",
                "high",
                "filesystem",
                ".git",
                1,
                "git directory link could not be resolved safely",
                f"link target could not be resolved: {type(exc).__name__}",
            )
            return
        if not _is_within(resolved, self.root):
            self.findings.add(
                "external_symlink",
                "high",
                "filesystem",
                ".git",
                1,
                "git directory link points outside repository",
                f"link target outside repository: {resolved}",
            )

    @staticmethod
    def _join_rel(base_rel: str, name: str) -> str:
        if base_rel in ("", "."):
            return name
        return f"{base_rel}/{name}"

    def _record_git_key_unreadable(self, rel: str, error_name: str) -> None:
        self.unreadable_files.append({"path": rel, "error": error_name})
        _append_unique(self.key_files_unreadable, rel)

    def _inspect_git_config(self, gitdir_path: Path, base_rel: str) -> None:
        rel_config = self._join_rel(base_rel, "config")
        config_path = gitdir_path / "config"
        try:
            st = os.lstat(config_path)
        except FileNotFoundError:
            return
        except OSError as exc:
            self._record_git_key_unreadable(rel_config, type(exc).__name__)
            return
        if (
            stat.S_ISLNK(st.st_mode)
            or _is_link_like(str(config_path))
            or not stat.S_ISREG(st.st_mode)
        ):
            self._record_git_key_unreadable(rel_config, "NotRegularFile")
            return
        try:
            with open(config_path, "rb") as handle:
                data = handle.read(GIT_CONFIG_LIMIT)
        except OSError as exc:
            self._record_git_key_unreadable(rel_config, type(exc).__name__)
            return
        if st.st_size > GIT_CONFIG_LIMIT:
            self.truncated_files.append(
                {
                    "path": rel_config,
                    "size": int(st.st_size),
                    "bytes_read": len(data),
                }
            )
            _append_unique(self.key_files_truncated, rel_config)
        text = data.decode("utf-8", errors="replace")
        in_core = False
        hooks_value: str | None = None
        hooks_line = 1
        for index, raw_line in enumerate(text.split("\n"), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            header = re.match(r"^\s*\[([^\]]+)\]", raw_line)
            if header:
                in_core = header.group(1).strip().lower() == "core"
                continue
            if not in_core:
                continue
            assignment = re.match(
                r"^\s*([A-Za-z][A-Za-z0-9.-]*)\s*(?:=\s*(.*))?$", raw_line
            )
            if not assignment:
                continue
            key = assignment.group(1).lower()
            if key != "hookspath":
                continue
            raw_value = assignment.group(2) if assignment.group(2) is not None else ""
            hooks_value = _parse_git_config_value(raw_value)
            hooks_line = index
        if hooks_value and hooks_value.lower() not in ("nul", "/dev/null"):
            self.findings.add(
                "git_hooks_path",
                "high",
                "install_hook",
                rel_config,
                hooks_line,
                "core.hooksPath set in git config",
                f"core.hooksPath={hooks_value}",
            )

    def _inspect_git_hooks(self, gitdir_path: Path, base_rel: str) -> None:
        rel_hooks = self._join_rel(base_rel, "hooks")
        hooks_path = gitdir_path / "hooks"
        try:
            st = os.lstat(hooks_path)
        except FileNotFoundError:
            return
        except OSError as exc:
            self.unreadable_dirs.append(
                {"path": rel_hooks, "error": type(exc).__name__}
            )
            return
        if (
            stat.S_ISLNK(st.st_mode)
            or _is_link_like(str(hooks_path))
            or not stat.S_ISDIR(st.st_mode)
        ):
            self.unreadable_dirs.append(
                {
                    "path": rel_hooks,
                    "error": "LinkNotFollowed" if _is_link_like(str(hooks_path)) else "NotADirectory",
                }
            )
            return
        try:
            with os.scandir(str(hooks_path)) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError as exc:
            self.unreadable_dirs.append(
                {"path": rel_hooks, "error": type(exc).__name__}
            )
            return
        for entry in entries:
            name = entry.name
            if name.lower().endswith(".sample"):
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            if is_dir:
                continue
            hook_rel = f"{rel_hooks}/{name}"
            self.findings.add(
                "git_hook",
                "high",
                "install_hook",
                hook_rel,
                1,
                "non-sample git hook present",
                f"non-sample git hook present: {hook_rel}",
            )

    def _resolve_git_head(self, gitdir_path: Path) -> None:
        self.git = {
            "present": True,
            "commit_sha": None,
            "source": None,
            "error": None,
        }
        self.commit_sha = None
        head_path = gitdir_path / "HEAD"
        try:
            raw = _read_regular_limited(str(head_path), GIT_HEAD_LIMIT)
        except OSError as exc:
            self.git["error"] = f"cannot read HEAD: {type(exc).__name__}"
            return
        text = raw.decode("utf-8", errors="replace").strip()
        if SHA_RE.fullmatch(text):
            self._set_commit(text.lower(), "detached")
            return
        if not text.startswith("ref:"):
            self.git["error"] = "HEAD is neither a commit hash nor a ref"
            return
        ref = text[4:].strip()
        try:
            sha, source = self._resolve_git_ref(gitdir_path, ref, 8)
        except _GitError as exc:
            self.git["error"] = str(exc)
            return
        except OSError as exc:
            self.git["error"] = f"cannot resolve ref: {type(exc).__name__}"
            return
        self._set_commit(sha, source)

    def _set_commit(self, sha: str, source: str) -> None:
        self.commit_sha = sha
        self.git["present"] = True
        self.git["commit_sha"] = sha
        self.git["source"] = source
        self.git["error"] = None

    def _resolve_git_ref(
        self, gitdir_path: Path, ref: str, remaining: int
    ) -> tuple[str, str]:
        if not ref or not ref.startswith("refs/"):
            raise _GitError("invalid ref name")
        if (
            ".." in ref
            or "\\" in ref
            or ref.startswith("/")
            or os.path.isabs(ref)
            or "\x00" in ref
            or "\n" in ref
            or "\r" in ref
        ):
            raise _GitError("invalid ref name")
        candidate = Path(
            os.path.abspath(
                os.path.normpath(os.path.join(str(gitdir_path), *ref.split("/")))
            )
        )
        if not _is_within(candidate, gitdir_path):
            raise _GitError("ref escapes git directory")
        try:
            resolved_candidate = candidate.resolve(strict=False)
        except (OSError, RuntimeError, ValueError) as exc:
            raise _GitError(f"ref cannot be resolved: {type(exc).__name__}")
        if not _is_within(resolved_candidate, gitdir_path):
            raise _GitError("ref escapes git directory")
        invalid_loose = False
        if os.path.lexists(str(candidate)):
            try:
                raw = _read_regular_limited(str(candidate), GIT_REF_LIMIT)
            except FileNotFoundError:
                raw = b""
            except OSError as exc:
                raise _GitError(f"cannot read loose ref: {type(exc).__name__}")
            if raw:
                content = raw.decode("utf-8", errors="replace").strip()
                if SHA_RE.fullmatch(content):
                    return content.lower(), "loose_ref"
                if content.startswith("ref:"):
                    if remaining <= 0:
                        raise _GitError("symbolic ref chain too deep")
                    next_ref = content[4:].strip()
                    return self._resolve_git_ref(gitdir_path, next_ref, remaining - 1)
                invalid_loose = True
        packed = self._lookup_packed_ref(gitdir_path, ref)
        if packed is not None:
            return packed, "packed_refs"
        if invalid_loose:
            raise _GitError("invalid loose ref content")
        raise _GitError("ref not found")

    @staticmethod
    def _lookup_packed_ref(gitdir_path: Path, ref: str) -> str | None:
        packed_path = gitdir_path / "packed-refs"
        try:
            st = os.lstat(packed_path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise _GitError(f"cannot read packed-refs: {type(exc).__name__}")
        if (
            stat.S_ISLNK(st.st_mode)
            or _is_link_like(str(packed_path))
            or not stat.S_ISREG(st.st_mode)
        ):
            raise _GitError("packed-refs is not a regular file")
        try:
            with open(packed_path, "r", encoding="utf-8", errors="replace") as handle:
                for raw_line in handle:
                    line = raw_line.strip()
                    if not line or line.startswith("#") or line.startswith("^"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) != 2:
                        continue
                    sha, name = parts
                    if name == ref and SHA_RE.fullmatch(sha):
                        return sha.lower()
        except OSError as exc:
            raise _GitError(f"cannot read packed-refs: {type(exc).__name__}")
        return None


def _validate_out_path(out_value: str, target: Path) -> Path:
    if out_value is None or not str(out_value).strip():
        raise ValueError("--out path is empty")
    try:
        resolved = Path(out_value).resolve(strict=False)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError(f"--out path cannot be resolved: {type(exc).__name__}")
    parent = resolved.parent
    if not parent.exists() or not parent.is_dir():
        raise ValueError("--out parent directory does not exist or is not a directory")
    if _is_within(resolved, target):
        raise ValueError("--out must be outside the target directory")
    if resolved.exists() and resolved.is_dir():
        raise ValueError("--out path is a directory")
    return resolved


def _format_summary(report: dict[str, Any], exit_code: int) -> str:
    counts = report["counts"]
    coverage = report["coverage"]
    git = coverage["git"]
    lines = [
        f"repo_triage {VERSION} - {report['verdict']} (exit {exit_code})",
        f"target: {report['target']}",
        f"commit_sha: {report['commit_sha'] or 'null'}",
        (
            f"counts: total={counts['total']} high={counts['high']} "
            f"medium={counts['medium']} low={counts['low']} info={counts['info']}"
        ),
        (
            f"coverage: complete={str(coverage['complete']).lower()} "
            f"files_seen={coverage['files_seen']} "
            f"files_scanned={coverage['files_scanned']} "
            f"files_skipped={coverage['files_skipped']} "
            f"limits_hit={str(coverage['limits_hit']).lower()} "
            f"bytes_read={coverage['bytes_read']}"
        ),
        (
            f"git: present={str(git['present']).lower()} "
            f"source={git['source']} error={git['error']}"
        ),
    ]
    if coverage["skipped_dirs"]:
        skipped_dirs = ", ".join(
            f"{item['path']} ({item['reason']})" for item in coverage["skipped_dirs"]
        )
        lines.append(f"skipped_dirs: {skipped_dirs}")
    reasons = coverage["skipped_by_reason"]
    lines.append(
        "skipped_by_reason: "
        + " ".join(f"{key}={reasons[key]}" for key in REASON_KEYS)
    )
    if coverage["truncated_files"]:
        lines.append(f"truncated_files: {len(coverage['truncated_files'])}")
    if coverage["unreadable_files"]:
        lines.append(f"unreadable_files: {len(coverage['unreadable_files'])}")
    if coverage["unreadable_dirs"]:
        lines.append(f"unreadable_dirs: {len(coverage['unreadable_dirs'])}")
    if coverage["key_files_truncated"]:
        lines.append(
            "key_files_truncated: " + ", ".join(coverage["key_files_truncated"])
        )
    if coverage["key_files_unreadable"]:
        lines.append(
            "key_files_unreadable: " + ", ".join(coverage["key_files_unreadable"])
        )
    if coverage["file_limit_reached"]:
        lines.append("file_limit_reached: true")
    lines.append("findings:")
    shown = report["findings"][:100]
    for finding in shown:
        lines.append(
            f"  [{finding['severity']}] {finding['path']}:{finding['line']} "
            f"{finding['rule']} - {finding['message']} | {finding['evidence']}"
        )
    if not report["findings"]:
        lines.append("  (none)")
    omitted = len(report["findings"]) - len(shown)
    if omitted > 0:
        lines.append(f"  ... {omitted} more finding(s) omitted")
    lines.append(f"notice: {report['limits']['notice']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repo_triage.py",
        description=(
            "Read-only deterministic static triage for local repository copies. "
            "CLEAN is not a security guarantee."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser(
        "scan", help="scan a local repository copy (read-only)"
    )
    scan.add_argument("path", help="repository directory to scan")
    scan.add_argument(
        "--json",
        action="store_true",
        help="print the full JSON report to stdout (when --out is given, only the file is written)",
    )
    scan.add_argument(
        "--out",
        metavar="PATH",
        help="write the full JSON report to PATH; must be outside the target directory",
    )
    scan.add_argument(
        "--max-files",
        type=int,
        default=DEFAULT_MAX_FILES,
        metavar="N",
        help=f"maximum non-directory entries to inspect (default {DEFAULT_MAX_FILES})",
    )
    scan.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        metavar="N",
        help=f"maximum bytes read per file (default {DEFAULT_MAX_FILE_BYTES})",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "scan":
        print("repo_triage: unknown command", file=sys.stderr)
        return 2
    if args.max_files <= 0:
        print("repo_triage: --max-files must be a positive integer", file=sys.stderr)
        return 2
    if args.max_file_bytes <= 0:
        print(
            "repo_triage: --max-file-bytes must be a positive integer", file=sys.stderr
        )
        return 2
    try:
        target = Path(args.path).resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        print(
            f"repo_triage: cannot resolve target path: {type(exc).__name__}",
            file=sys.stderr,
        )
        return 2
    if not target.exists() or not target.is_dir():
        print(
            "repo_triage: target does not exist or is not a directory", file=sys.stderr
        )
        return 2
    try:
        os.listdir(str(target))
    except OSError as exc:
        print(
            f"repo_triage: cannot list target directory: {type(exc).__name__}",
            file=sys.stderr,
        )
        return 2
    out_path: Path | None = None
    if args.out is not None:
        try:
            out_path = _validate_out_path(args.out, target)
        except ValueError as exc:
            print(f"repo_triage: {exc}", file=sys.stderr)
            return 2
    scan = _Scan(target, args.max_files, args.max_file_bytes)
    report, exit_code = scan.run()
    if out_path is not None:
        try:
            out_path = _validate_out_path(args.out, target)
        except ValueError as exc:
            print(f"repo_triage: {exc}", file=sys.stderr)
            return 2
        payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        try:
            with open(out_path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
        except OSError as exc:
            print(
                f"repo_triage: cannot write output file: {type(exc).__name__}",
                file=sys.stderr,
            )
            return 2
        return exit_code
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return exit_code
    print(_format_summary(report, exit_code))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
