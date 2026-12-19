#!/usr/bin/env python3
"""Check that the documents and port manifests name the current release.

Sources of truth (read from the Swift package):
  * the release:          DaywardKit.version          in Sources/DaywardKit/DaywardKit.swift
  * the protocol version: ProtocolMessage.protocolVersion in Sources/DaywardKit/Message/ProtocolMessage.swift

Every mismatch is collected and printed before the script exits with status 1.
Python 3 standard library only; no network; runs from any directory.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors = []


def rel(path):
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def fail(path, line, found, expected):
    where = rel(path) + (":%d" % line if line else "")
    errors.append("%s: found %s, expected %s" % (where, found, expected))


def read_lines(path):
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        fail(path, 0, "unreadable file (%s)" % exc.strerror, "the file to exist")
        return None


def find_value(path, pattern, what):
    lines = read_lines(path)
    if lines is None:
        return None
    rx = re.compile(pattern)
    for line in lines:
        m = rx.search(line)
        if m:
            return m.group(1)
    fail(path, 0, "no %s" % what, "a line matching %s" % pattern)
    return None


def check_lines(path, rx_pairs, lines=None):
    """rx_pairs: list of (compiled regex with one group, expected string, label)."""
    if lines is None:
        lines = read_lines(path)
    if lines is None:
        return
    for number, text in enumerate(lines, 1):
        for rx, expected, _label in rx_pairs:
            for m in rx.finditer(text):
                if m.group(1) != expected:
                    fail(path, number, "`%s`" % m.group(0), expected)


def expect_first(path, rx, expected, what, lines=None):
    """The first line matching rx must carry `expected` in group 1."""
    if lines is None:
        lines = read_lines(path)
    if lines is None:
        return
    for number, text in enumerate(lines, 1):
        m = rx.search(text)
        if m:
            if m.group(1) != expected:
                fail(path, number, "%s `%s`" % (what, m.group(1)), expected)
            return
    fail(path, 0, "no %s" % what, "a line matching %s" % rx.pattern)


release = find_value(
    ROOT / "Sources/DaywardKit/DaywardKit.swift",
    r'public static let version = "([0-9]+\.[0-9]+\.[0-9]+)"',
    "DaywardKit.version",
)
proto = find_value(
    ROOT / "Sources/DaywardKit/Message/ProtocolMessage.swift",
    r'public static let protocolVersion = "([0-9]+\.[0-9]+)"',
    "protocolVersion",
)

if release is None or proto is None:
    for e in errors:
        print(e)
    print("release documents: cannot read the release or the protocol version")
    sys.exit(1)


NUM = r"([0-9]+\.[0-9]+\.[0-9]+)"
REPO = r"idttm/dayward"

# a. README status line
readme = ROOT / "README.md"
lines = read_lines(readme)
if lines is not None:
    for number, text in enumerate(lines, 1):
        if text.startswith("> **Status:"):
            if "protocol version `%s`" % proto not in text:
                m = re.search(r"protocol version `([^`]*)`", text)
                fail(readme, number,
                     "protocol version `%s`" % (m.group(1) if m else "(none)"),
                     "protocol version `%s`" % proto)
            break
    else:
        fail(readme, 0, "no status line", "a line starting `> **Status:`")

# b. install references to this repository, in README.md and every port README
install = [
    (re.compile(r"dayward\.git@v" + NUM), release, "git@"),
    (re.compile(r"dayward/ports/go@v" + NUM), release, "go@"),
    (re.compile(r"ports/go/v" + NUM), release, "go tag"),
    (re.compile(r"dayward-kotlin:" + NUM), release, "kotlin coordinate"),
    (re.compile(r"port version " + NUM), release, "kotlin status"),
    (re.compile(r"Version " + NUM + r" of this package"), release, "typescript status"),
]
line_scoped = [
    re.compile(r'tag = "v' + NUM + '"'),
    re.compile(r"--branch v" + NUM),
    re.compile(r'from: "' + NUM + '"'),
]
pages = [readme] + sorted((ROOT / "ports").glob("*/README.md"))
for page in pages:
    text_lines = lines if page == readme else read_lines(page)
    if text_lines is None:
        continue
    check_lines(page, install, text_lines)
    for number, text in enumerate(text_lines, 1):
        if REPO not in text:
            continue
        for rx in line_scoped:
            for m in rx.finditer(text):
                if m.group(1) != release:
                    fail(page, number, "`%s`" % m.group(0), release)

# c. docs/VERSIONING.md
ver = ROOT / "docs/VERSIONING.md"
ver_lines = read_lines(ver)
if ver_lines is not None:
    expect_first(ver, re.compile(r"^\| Release \| `v([0-9.]+)` \|"), release,
                 "Release example v", ver_lines)
    expect_first(ver, re.compile(r"^\| Package version \| `([0-9.]+)` \|"), release,
                 "Package version example", ver_lines)
    para = [(n, t) for n, t in enumerate(ver_lines, 1)]
    start = next((n for n, t in para if t.startswith("**Releases before 1.0.**")), None)
    if start is None:
        fail(ver, 0, "no 'Releases before 1.0' paragraph", "a line starting `**Releases before 1.0.**`")
    else:
        found = 0
        n = start
        while n <= len(ver_lines) and ver_lines[n - 1].strip():
            for m in re.finditer(r'from: "([0-9.]+)"', ver_lines[n - 1]):
                found += 1
                if m.group(1) != release:
                    fail(ver, n, '`from: "%s"`' % m.group(1), release)
            n += 1
        if found != 2:
            fail(ver, start, "%d `from:` examples in the paragraph" % found, "2")
    start = next((n for n, t in para if t.startswith("**Go tags.**")), None)
    if start is None:
        fail(ver, 0, "no 'Go tags' paragraph", "a line starting `**Go tags.**`")
    else:
        found = 0
        n = start
        while n <= len(ver_lines) and ver_lines[n - 1].strip():
            for m in re.finditer(r"ports/go(?:/|@)v([0-9]+\.[0-9]+\.[0-9]+)", ver_lines[n - 1]):
                found += 1
                if m.group(1) != release:
                    fail(ver, n, "`%s`" % m.group(0), "v" + release)
            n += 1
        if found != 2:
            fail(ver, start, "%d Go tag examples in the paragraph" % found, "2")

# d. port manifests
def manifest(rel_path, rx, what, section=None):
    path = ROOT / rel_path
    mlines = read_lines(path)
    if mlines is None:
        return
    inside = section is None
    for number, text in enumerate(mlines, 1):
        if section is not None and text.startswith("["):
            inside = text.strip() == section
            continue
        if inside:
            m = rx.search(text)
            if m:
                if m.group(1) != release:
                    fail(path, number, "%s `%s`" % (what, m.group(1)), release)
                return
    fail(path, 0, "no %s" % what, "a line matching %s" % rx.pattern)


manifest("ports/python/pyproject.toml", re.compile(r'^version = "([^"]*)"'), "version")
manifest("ports/python/src/dayward/__init__.py", re.compile(r'^__version__ = "([^"]*)"'), "__version__")
manifest("ports/typescript/package.json", re.compile(r'^\s*"version":\s*"([^"]*)"'), "version")
manifest("ports/rust/Cargo.toml", re.compile(r'^version = "([^"]*)"'), "[package] version", "[package]")
manifest("ports/kotlin/build.gradle.kts", re.compile(r'^version = "([^"]*)"'), "version")

# e. CHANGELOG first section heading
cl = ROOT / "CHANGELOG.md"
cl_lines = read_lines(cl)
if cl_lines is not None:
    for number, text in enumerate(cl_lines, 1):
        if text.startswith("## "):
            if not (text.startswith("## " + release) or text.strip() == "## Unreleased"):
                fail(cl, number, "`%s`" % text.strip(), "`## %s` or `## Unreleased`" % release)
            break
    else:
        fail(cl, 0, "no `## ` heading", "`## %s` or `## Unreleased`" % release)

if errors:
    print("release documents do not agree with DaywardKit.version %s, protocol version %s:" % (release, proto))
    for e in errors:
        print("  " + e)
    sys.exit(1)
print("release documents name %s, protocol version %s" % (release, proto))
