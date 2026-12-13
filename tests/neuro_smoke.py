"""Run on Linux with a built CLI, a full JDK, Ghidra and a C compiler."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

cli = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/ghidra").resolve(strict=True)


def invoke(*args, fail=False):
    cmd = [cli, "--projects-dir", root, "--project", project, "--json", *args]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    if fail:
        assert result.returncode != 0, (args, result.stdout)
        return result.stderr
    assert result.returncode == 0, (args, result.stderr, result.stdout)
    return result.stdout


def row(*args):
    return json.loads(invoke(*args))[0]


with tempfile.TemporaryDirectory(prefix="cli-review-") as tmp:
    root = Path(tmp)
    project = "review"
    sample = root / "sample"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-x", "c", "-", "-o", sample],
                   input=b"""
        extern int puts(const char *);
        const char greeting[] = "Hello from Ghidra";
        int sum(int x) { int y = 1; for(int i=0;i<x;i++) y = y*3 + i; return y; }
        int main(void) { puts(greeting); return sum(greeting[0]); }
    """, check=True)
    try:
        invoke("import", sample)
        info = row("summary")
        assert info["binary_sha256"] == hashlib.sha256(sample.read_bytes()).hexdigest()
        full = row("decompile", "sum", "--with-vars")
        symbols = subprocess.check_output(["nm", sample], text=True)
        greeting = next(int(line.split()[0], 16) for line in symbols.splitlines()
                        if line.endswith(" greeting"))
        item = row("data-at", hex(greeting + 1))
        assert item["defined"] and item["offset"] == 1, item
        assert int(item["start"], 16) == greeting
        invoke("data-at", "0x1", fail=True)
        part = row("function", "decompile", "sum", "--page-bytes", "13")
        key = part["result_id"]
        code = part["code"]
        assert part["has_more"]
        while part["has_more"]:
            start = part["next_offset"]
            assert len(code.encode()) == start
            part = row("read-result", key, "--start", str(start), "--page-bytes", "13")
            assert part["result_id"] == key
            code += part["code"]
        assert full["code"] == code
        assert hashlib.sha256(code.encode()).hexdigest() == part["code_sha256"]
        invoke("read-result", key, "--start", "99999", fail=True)
        assert not row("data-at", "0x" + full["address"])["defined"]
        var = next(v["name"] for v in full["variables"] if v["name"] in code)
        invoke("function", "rename-var", "sum", "--var", var, "--name", var, fail=True)
        invoke("function", "rename-var", "sum", "--var", var, "--name", "runningSum")
        assert "stale" in invoke("read-result", key, "--start", "0", fail=True)
        assert "runningSum" in row("decompile", "sum")["code"]
        assert row("x-ref", "to", "0x" + full["address"])
        invoke("stop")
        assert "runningSum" in row("decompile", "sum")["code"]
        print("ELF checks passed", flush=True)
    finally:
        invoke("stop")
    project = "raw"
    blob = root / "sample.bin"
    blob.write_bytes(b"sample text only")
    profile = ("import", blob, "--raw-language", "x86:LE:32:default",
               "--base-address", "0x400000", "--no-analyze")
    invoke(*profile, "--entry-offset", "0x20", fail=True)
    try:
        invoke(*profile, "--entry-offset", "2")
        summary = row("summary")
        assert int(summary["min_address"], 16) == 0x400000
        assert summary["executable_format"] == "Raw Binary"
        invoke(*profile, fail=True)
        print("Raw checks passed")
    finally:
        invoke("stop")
