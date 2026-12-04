"""Build an index over Ghidra C exports.

Usage: python -I build_index.py <decompiled_dir> [<decompiled_dir> ...] <out_dir>

Writes:
  functions.tsv   file, function, address, lines
  sinks.tsv       file, function, line, sink, snippet   (command execution and unsafe copies)
  summary.md      per-file counts
"""
import os
import re
import sys

SINKS = {
    "system": re.compile(r"\bsystem\s*\("),
    "popen": re.compile(r"\bpopen\s*\("),
    "exec": re.compile(r"\bexecv?[lpe]*\s*\("),
    "zos_formsys": re.compile(r"\bzos_formsys(_cmd)?\s*\("),
    "zcfg_system": re.compile(r"\bzcfg_system\s*\("),
    "strcpy": re.compile(r"\bstrcpy\s*\("),
    "strcat": re.compile(r"\bstrcat\s*\("),
    "sprintf": re.compile(r"\bsprintf\s*\("),
    "gets": re.compile(r"\bgets\s*\("),
    "printf_fmt_var": re.compile(r"\b(printf|syslog)\s*\(\s*[a-z_]*Var|\bprintf\s*\(\s*\(char\s*\*\)"),
}
FUNC_RE = re.compile(r"^// ---- (\S+) @ ([0-9a-f]+)")


def index_file(path, rel, ftsv, stsv, counts):
    func, start, addr = None, 0, ""
    n_func = 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    for i, line in enumerate(lines, 1):
        m = FUNC_RE.match(line)
        if m:
            if func:
                ftsv.write(f"{rel}\t{func}\t{addr}\t{i - start}\n")
            func, addr, start = m.group(1), m.group(2), i
            n_func += 1
            continue
        for name, rx in SINKS.items():
            if rx.search(line):
                snippet = line.strip().replace("\t", " ")[:200]
                stsv.write(f"{rel}\t{func}\t{i}\t{name}\t{snippet}\n")
                counts.setdefault(rel, {}).setdefault(name, 0)
                counts[rel][name] += 1
    if func:
        ftsv.write(f"{rel}\t{func}\t{addr}\t{len(lines) - start + 1}\n")
    counts.setdefault(rel, {})["functions"] = n_func


def main():
    *dirs, out = sys.argv[1:]
    os.makedirs(out, exist_ok=True)
    counts = {}
    with open(os.path.join(out, "functions.tsv"), "w", encoding="utf-8") as ftsv, \
            open(os.path.join(out, "sinks.tsv"), "w", encoding="utf-8") as stsv:
        ftsv.write("file\tfunction\taddress\tlines\n")
        stsv.write("file\tfunction\tline\tsink\tsnippet\n")
        for d in dirs:
            for name in sorted(os.listdir(d)):
                if name.endswith(".c"):
                    index_file(os.path.join(d, name), name, ftsv, stsv, counts)
    keys = ["functions"] + list(SINKS)
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as md:
        md.write("| file | " + " | ".join(keys) + " |\n|" + "---|" * (len(keys) + 1) + "\n")
        for f in sorted(counts, key=lambda k: -sum(v for kk, v in counts[k].items() if kk != "functions")):
            md.write(f"| {f} | " + " | ".join(str(counts[f].get(k, 0)) for k in keys) + " |\n")
    total = sum(c.get("functions", 0) for c in counts.values())
    print(f"{len(counts)} files, {total} functions indexed -> {out}")


if __name__ == "__main__":
    main()
