"""Independent reference for the Sigillum canonical forms (SPEC.md).

Writes conformance/vectors.json. It shares no code with the Rust crate:
c1 is implemented here from the spec text and digests come from hashlib.
Run: python3 -I conformance/generate.py

Existing cases are frozen. Add cases at the end; never edit one.
The manifest cases (SPEC.md section 9) are a separate list after them.
"""

import hashlib
import json
import os


def c1(data: bytes) -> bytes:
    text = data.decode("utf-8", errors="strict")  # 1. strict UTF-8
    while text.startswith("\ufeff"):  # 2. leading BOMs
        text = text[1:]
    text = text.replace("\r\n", "\n").replace("\r", "\n")  # 3. line endings
    lines = [ln.rstrip(" \t") for ln in text.split("\n")]  # 4. trailing space/tab
    while lines and lines[-1] == "":  # 5. trailing blank lines
        lines.pop()
    if not lines:  # 6. join
        return b""
    return ("\n".join(lines) + "\n").encode("utf-8")


def stamp(scheme: str, canonical: bytes) -> str:
    return scheme + ":" + hashlib.sha256(canonical).hexdigest()


TEXT = [
    ("empty", ""),
    ("final newline added", "hello"),
    ("already canonical", "hello\n"),
    ("CRLF", "hello\r\n"),
    ("trailing whitespace and blank lines", "a  \r\nb\t\r\n\r\n\r\n"),
    ("BOM and lone CR", "\ufefftitle\rbody \n"),
    ("indentation and inner blank lines kept", "  indented\n\n\nkept\n"),
    ("composed e-acute", "caf\u00e9 \n"),
    ("decomposed e-acute is not normalised", "cafe\u0301\n"),
    ("whitespace only is empty", " \t\r\n\n\t \r"),
    ("whitespace-only inner line becomes empty", "a\n\t \nb"),
    ("leading blank lines kept", "\n\n a\n"),
    ("CR CR LF is two line endings", "a\r\r\nb"),
    ("lone CR at end", "a\r"),
    ("several leading BOMs", "\ufeff\ufeffx"),
    ("BOM after the start is content", "a\ufeffb\n\ufeff"),
    ("no-break space is content", "a\u00a0\n"),
    ("form feed and vertical tab are content", "a\f\nb\v\n"),
    ("unicode line separators are content", "a\u2028b\u0085c\n"),
    ("inner tabs and NUL kept", "a\tb\u0000c"),
    ("four-byte UTF-8", "seal \U0001f9ed  \n"),
    ("markdown hard break is removed", "line one  \nline two\n"),
]

RAW = [
    ("raw keeps CRLF", b"hello\r\n"),
    ("raw empty", b""),
    ("raw keeps BOM and trailing space", b"\xef\xbb\xbfa \n"),
    ("raw takes invalid UTF-8", b"\x00\xff\xfe"),
]

BAD = [
    ("invalid byte", b"a\xffb"),
    ("overlong encoding", b"\xc0\x80"),
    ("encoded surrogate", b"\xed\xa0\x80"),
    ("truncated sequence", b"ok\xe2\x82"),
]


# Manifests, format 1 (SPEC.md section 9). Each case names the files to
# create (path and content), the paths given to the builder, and whether
# --raw is on. Paths here use "/" only.
MANIFESTS = [
    ("text, CRLF and binary",
     [("a.txt", "hello\n"), ("b.txt", "hello\r\n"), ("img.bin", b"\x89PNG\r\n\x1a\n\x00\xff")],
     ["."], False),
    ("raw stamps every file sha256",
     [("a.txt", "hello\n"), ("b.txt", "hello\r\n"), ("img.bin", b"\x89PNG\r\n\x1a\n\x00\xff")],
     ["."], True),
    ("sorted by path bytes",
     [("z", "z"), ("a/b", "ab"), ("a.txt", "a."), ("a-b", "a-"), ("B.md", "B"), ("\u00e9.txt", "e")],
     ["."], False),
    (".git skipped, files listed once",
     [("src/x.rs", "fn x() {}\n"), (".git/config", "[core]\n"), ("src/.git", "gitdir: ../.git\n"),
      ("docs/a.md", "# A\n"), ("docs/b.md", "# B\n")],
     ["src", "./src/x.rs", "docs/a.md", "docs//a.md"], False),
    ("empty and whitespace-only files share the empty c1 stamp",
     [("e", ""), ("w", " \t\r\n\n")],
     ["e", "w"], False),
    ("a file that is not UTF-8 is stamped sha256",
     [("latin1.txt", b"caf\xe9\n"), ("utf8.txt", "caf\u00e9\n")],
     ["."], False),
    ("spaces inside a path are kept",
     [("my notes/to  do.md", "- [ ] ship\n")],
     ["my notes"], False),
]

BAD_PATHS = [
    ("absolute path", "/etc/hosts"),
    ("dot-dot component", "a/../b"),
    ("dot-dot alone", ".."),
    ("line feed in a path", "a\nb"),
    ("carriage return in a path", "a\rb"),
    ("trailing space", "notes "),
    ("empty path", ""),
]


def manifest_path(given: str) -> str:
    if given == "" or given.startswith("/"):
        raise ValueError(given)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in given) or "\\" in given:
        raise ValueError(given)
    segs = []
    for seg in given.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            raise ValueError(given)
        segs.append(seg)
    out = "/".join(segs)
    if out.endswith(" "):
        raise ValueError(given)
    return out


def file_stamp(data: bytes, raw: bool) -> str:
    if not raw:
        try:
            return stamp("sha256-c1", c1(data))
        except UnicodeDecodeError:
            pass
    return stamp("sha256", data)


def build_manifest(files: dict, inputs: list, raw: bool) -> str:
    chosen = set()
    for given in inputs:
        rel = manifest_path(given)
        if rel in files:
            chosen.add(rel)
            continue
        prefix = rel + "/" if rel else ""
        for path in files:
            if path.startswith(prefix) and ".git" not in path[len(prefix):].split("/"):
                chosen.add(path)
    lines = [f"{file_stamp(files[p], raw)}  {p}\n" for p in sorted(chosen, key=lambda p: p.encode("utf-8"))]
    return "".join(lines)


def file_entry(path: str, content) -> dict:
    if isinstance(content, str):
        return {"path": path, "input": content}
    return {"path": path, "input_hex": content.hex()}


def manifest_cases() -> list:
    cases = []
    for name, files, inputs, raw in MANIFESTS:
        data = {p: (c.encode("utf-8") if isinstance(c, str) else c) for p, c in files}
        text = build_manifest(data, inputs, raw)
        cases.append({"name": name, "files": [file_entry(p, c) for p, c in files],
                      "paths": inputs, "raw": raw, "manifest": text,
                      "stamp": stamp("sha256-c1", c1(text.encode("utf-8")))})
    for name, given in BAD_PATHS:
        try:
            manifest_path(given)
        except ValueError:
            pass
        else:
            raise SystemExit(f"{name}: expected the path to be refused")
        cases.append({"name": name, "paths": [given], "error": "bad-path"})
    return cases


def main() -> None:
    cases = []
    for name, text in TEXT:
        data = text.encode("utf-8")
        out = c1(data)
        cases.append({"name": name, "scheme": "sha256-c1", "input": text,
                      "canonical": out.decode("utf-8"), "stamp": stamp("sha256-c1", out)})
    for name, data in RAW:
        cases.append({"name": name, "scheme": "sha256", "input_hex": data.hex(),
                      "stamp": stamp("sha256", data)})
    for name, data in BAD:
        try:
            c1(data)
        except UnicodeDecodeError:
            pass
        else:
            raise SystemExit(f"{name}: expected a decode error")
        cases.append({"name": name, "scheme": "sha256-c1", "input_hex": data.hex(),
                      "error": "not-utf8"})
    doc = {
        "spec": "Sigillum canonical forms, SPEC.md",
        "note": ("Generated by conformance/generate.py. Text cases give input and canonical "
                 "as JSON strings; byte cases give input_hex. Every case must produce stamp, "
                 "or fail with error."),
        "cases": cases,
        "manifest_note": ("Manifests, format 1 (SPEC.md section 9). Create files (input or "
                          "input_hex) under an empty root, build a manifest of paths (raw: "
                          "--raw), and get exactly manifest and stamp, or fail with error."),
        "manifests": manifest_cases(),
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json")
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write("{\n")
        f.write(f'  "spec": {json.dumps(doc["spec"])},\n')
        f.write(f'  "note": {json.dumps(doc["note"])},\n')
        f.write('  "cases": [\n')
        f.write(",\n".join("    " + json.dumps(c, ensure_ascii=True) for c in cases))
        f.write("\n  ],\n")
        f.write(f'  "manifest_note": {json.dumps(doc["manifest_note"])},\n')
        f.write('  "manifests": [\n')
        f.write(",\n".join("    " + json.dumps(c, ensure_ascii=True) for c in doc["manifests"]))
        f.write("\n  ]\n}\n")


if __name__ == "__main__":
    main()
