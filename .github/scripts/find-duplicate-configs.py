#!/usr/bin/env python3
# Find configs that build and test the same thing. Every config is run
# through parallel-make-check.py --configure-only, then compared by what
# configure wrote (config.status and wolfssl/options.h), the
# user_settings.h staged in its build dir, and the config keys that act
# after configure (make flags, check, prepare and run commands). In each
# group of matching configs the first one, in the order the files and
# configs are given, covers the others. A config whose configure fails is
# never grouped.
#
#   .github/scripts/find-duplicate-configs.py [-o DIR] [--runs-on RUNNER]
#       CONFIGS.json...
#
# Each file's "base" sets what its configs share and names the runs-on of
# the workflow job that builds it. Its configs are only grouped with
# configs on the same runner: a build on one runner never covers another's.
# --runs-on takes only the files on that runner, so a job on each runner
# can configure that runner's files the way its workflows do.
#
# Prints a Markdown report, adds it to the GitHub step summary and writes
# it to DIR/report.md. DIR/duplicate-configs.json lists each config's
# status and fingerprint; its "version" goes up when the format changes
# incompatibly. DIR/fingerprints/ has the text each fingerprint hashes and
# DIR/logs/ the log of each failed config.
#
# Each file's "inputs" has the sha256 of configure.ac, the tracked m4
# macros, the file, its user_settings headers and the scripts its prepare
# commands name. A job may skip a config in "skips" only when the inputs of
# its file and its covering config's file match its tree, and never on a
# push to master.

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib.util
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VERSION = 1
SCRIPTS = Path(__file__).resolve().parent
PMC = SCRIPTS / "parallel-make-check.py"
ENTRY = re.compile(r'^([SD])\["(\w+)"\]=')
CONFIGURE_ERROR = re.compile(r"^configure: error: (.*)$", re.M)
# config.status entries that contain the configure args or the time.
IGNORED = {"S:WOLFSSL_CONFIG_ARGS", "S:CONFIGURE_OPTIONS",
           "S:WOLFSSL_BUILD_DATE"}
# Config keys that configure output already reflects, or that do not change
# what is built and tested.
CONFIGURE_KEYS = {"name", "configure", "cc", "minutes", "minutes_provided",
                  "user_settings"}


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


pmc = load("parallel_make_check", PMC)


def first_line(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True).stdout
    except OSError:
        return "unknown"
    return out.splitlines()[0] if out.strip() else "unknown"


def os_name() -> str:
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip('"')
    except OSError:
        pass
    return platform.platform(terse=True)


def status_entries(path: Path) -> dict[str, str]:
    # S[] and D[] entries; a long value continues on lines that start with
    # a quote.
    entries: dict[str, str] = {}
    cur = None
    for line in path.read_text().splitlines(keepends=True):
        m = ENTRY.match(line)
        if m:
            cur = f"{m.group(1)}:{m.group(2)}"
            entries[cur] = line
        elif cur and line.startswith('"'):
            entries[cur] += line
        else:
            cur = None
    return entries


def after_configure(cfg) -> dict:
    return {k: v for k, v in dataclasses.asdict(cfg).items()
            if k not in CONFIGURE_KEYS}


def configure_output(bdir: Path) -> str:
    entries = status_entries(bdir / "config.status")
    parts = [v for k, v in entries.items() if k not in IGNORED]
    parts.append((bdir / "wolfssl" / "options.h").read_text())
    settings = bdir / "user_settings.h"
    if settings.exists():
        parts.append(settings.read_text())
    text = "".join(parts)
    for path, name in ((bdir, "$BUILD"), (pmc.SRCDIR, "$SRC")):
        text = text.replace(str(path), name)
    return text


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def file_base(path: str) -> tuple[str, dict]:
    """The runner and the config settings in the "base" of a file
    load_configs has already checked."""
    top = json.loads(Path(path).read_text())
    base = top.get("base", {}) if isinstance(top, dict) else {}
    if not base.get("runs_on"):
        sys.exit(f"{path}: no \"runs_on\" in its \"base\"")
    fields = {f.name for f in dataclasses.fields(pmc.Config)}
    return base["runs_on"], {k: v for k, v in base.items() if k in fields}


def inputs(path: str, configs: list) -> dict[str, str]:
    """The sha256 of each file that sets what the configs of path build,
    by its path in the source tree."""
    rels = ["configure.ac", os.path.relpath(Path(path).resolve(), pmc.SRCDIR)]
    # Only tracked macros: autogen.sh adds the host's libtool ones to m4/.
    rels += subprocess.run(["git", "-C", str(pmc.SRCDIR), "ls-files",
                            "m4/*.m4"], stdout=subprocess.PIPE, text=True,
                           check=True).stdout.splitlines()
    rels += sorted({cfg.user_settings for cfg in configs if cfg.user_settings})
    # Commands run in the build dir, so ../ is the source tree.
    rels += sorted({arg[3:] for cfg in configs for cmd in cfg.prepare
                    for arg in cmd if arg.startswith("../")})
    return {rel: hashlib.sha256((pmc.SRCDIR / rel).read_bytes()).hexdigest()
            for rel in rels if (pmc.SRCDIR / rel).is_file()}


def configure_file(path: str, runner: str | None, threads: int,
                   out: Path) -> tuple[dict | None, list[dict]]:
    """The file's report entry and a row for each config it builds, or
    None for a file that is not on runner."""
    parsed = pmc.arg_parser().parse_args([path])
    configs = [cfg for cfg in pmc.load_configs(parsed, sys.exit)
               if cfg.build]
    runs_on, base = file_base(path)
    if runner and runs_on != runner:
        return None, []
    name = Path(path).name
    entry = {"file": name, "runs_on": runs_on, "base": base,
             "inputs": inputs(path, configs)}
    if not configs:
        return entry, []
    # The report goes to the step summary, not the make check table.
    env = {k: v for k, v in os.environ.items()
           if k != "GITHUB_STEP_SUMMARY"}
    with tempfile.TemporaryDirectory() as tmp:
        results = Path(tmp) / "results.json"
        # It exits 1 when a config fails, but still writes the results.
        rc = subprocess.run([sys.executable, str(PMC), "--configure-only",
                             "--no-fail-fast", "--timeout", "10",
                             "--results", str(results),
                             "--threads", str(threads), path] +
                            [cfg.name for cfg in configs], env=env).returncode
        if not results.exists():
            sys.exit(f"{path}: {PMC.name} exited {rc} without results")
        failures = json.loads(results.read_text())
    # Settings shown per config are the ones that differ from the file's.
    default = after_configure(pmc.Config("", **base))
    rows = []
    for cfg in configs:
        shards = pmc.shard_instances(cfg)
        bdirs = [pmc.SRCDIR / f"build-{c.name}" for c in shards]
        failed = [c.name for c in shards if failures[c.name]]
        row = {"file": name, "name": cfg.name,
               "runs_on": runs_on, "configure": cfg.configure,
               "settings": {k: v for k, v in after_configure(cfg).items()
                            if v != default[k]}}
        if not failed:
            conf = configure_output(bdirs[0])
            row["after"] = after_configure(cfg)
            text = conf + json.dumps(row["after"], sort_keys=True) + "\n"
            row["status"] = "unique"
            row["fingerprint"] = sha256(text)
            row["configure_fingerprint"] = sha256(conf)
            (out / "fingerprints" /
             f"{row['fingerprint'][:12]}.txt").write_text(text)
        else:
            err = []
            for shard in failed:
                log = pmc.SRCDIR / f"build-{shard}" / "make-check.log"
                text = log.read_text() if log.exists() else ""
                err += CONFIGURE_ERROR.findall(text)
                (out / "logs" /
                 f"{Path(path).stem}-{shard}.log").write_text(text)
            row["status"] = "failed"
            # The last error line is the message; earlier ones name the dir.
            row["error"] = err[-1] if err else "configure failed"
        for bdir in bdirs:
            shutil.rmtree(bdir, ignore_errors=True)
        rows.append(row)
    return entry, rows


def group(rows: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    by_fp: dict[str, list[int]] = {}
    by_conf: dict[str, list[int]] = {}
    for i, row in enumerate(rows):
        if row["status"] == "unique":
            by_fp.setdefault((row["runs_on"], row["fingerprint"]),
                             []).append(i)
            by_conf.setdefault((row["runs_on"], row["configure_fingerprint"]),
                               []).append(i)
    same_configure = [{"configure_fingerprint": fp, "configs": idx}
                      for (_, fp), idx in by_conf.items()
                      if len({rows[i]["fingerprint"] for i in idx}) > 1]
    groups = []
    skips = []
    for (_, fp), idx in by_fp.items():
        if len(idx) < 2:
            continue
        cover = rows[idx[0]]
        cover["status"] = "covering"
        for i in idx[1:]:
            rows[i]["status"] = "skip"
            skips.append({"file": rows[i]["file"], "name": rows[i]["name"],
                          "covered_by": {"file": cover["file"],
                                         "name": cover["name"]}})
        groups.append({"fingerprint": fp, "covering": idx[0],
                       "skips": idx[1:]})
    return groups, skips, same_configure


def words(args: list[str]) -> list[str]:
    out = []
    for arg in args:
        key, eq, val = arg.partition("=")
        if eq and key.endswith("FLAGS"):
            out += [f"{key}={v}" for v in val.split()]
        else:
            out.append(arg)
    return out


def differs(args: list[str], cover: list[str]) -> str:
    a, b = words(args), words(cover)
    adds = " ".join(w for w in a if w not in b)
    drops = " ".join(w for w in b if w not in a)
    parts = ([f"adds `{adds}`"] if adds else []) + \
        ([f"drops `{drops}`"] if drops else [])
    if parts:
        return ", ".join(parts)
    return "same args" if args == cover else "same args in another order"


def where(row: dict) -> str:
    return f"{row['file']}:{row['name']}"


def args_text(row: dict) -> str:
    args = " ".join(shlex.quote(a) for a in row["configure"])
    return f"`{args or '(no args)'}`"


def describe(row: dict) -> str:
    return args_text(row) + "".join(
        f", {k} `{json.dumps(v)}`" for k, v in row["settings"].items())


def report(data: dict) -> str:
    rows = data["configs"]
    count = {}
    for row in rows:
        count[row["status"]] = count.get(row["status"], 0) + 1
    out = ["## Duplicate configs", "",
           f"- wolfssl: `{data['wolfssl']}`",
           f"- host: {', '.join(data['host'].values())}",
           f"- configured in {data['minutes']:.1f} min on "
           f"{data['threads']} threads",
           "- files, with the runner and settings in the \"base\" of "
           "each. Configs are only grouped with configs built on the same "
           "runner:"]
    for f in data["files"]:
        base = "".join(f", {k} `{json.dumps(v)}`"
                       for k, v in f["base"].items())
        out.append(f"  - {f['file']} on {f['runs_on']}{base}")
    out += ["", "| Configs | Count |", "|---|---|",
            f"| Listed | {len(rows)} |"]
    for status, label in (("covering", "Covering a group"),
                          ("skip", "Candidate skips"),
                          ("unique", "Unique"),
                          ("failed", "Configure failed, never skipped")):
        out.append(f"| {label} | {count.get(status, 0)} |")
    out += ["", "### Candidate skips", ""]
    if data["groups"]:
        out += ["Configs in a group configure the same and have the same "
                "make, check and run settings. The first one runs; adds and "
                "drops compare each other config's configure args with it.",
                ""]
    else:
        out.append("None.")
    for g in data["groups"]:
        cover = rows[g["covering"]]
        out.append(f"Fingerprint `{g['fingerprint'][:12]}`, "
                   f"{1 + len(g['skips'])} configs:")
        out.append(f"- runs {where(cover)} {describe(cover)}")
        for i in g["skips"]:
            row = rows[i]
            out.append(f"- skip {where(row)} {describe(row)}: "
                       f"{differs(row['configure'], cover['configure'])}")
        out.append("")
    near = data["same_configure"]
    if near:
        out += [f"<details><summary>Same configure, different flags "
                f"({len(near)} groups)</summary>", "",
                "These configure the same but differ in make flags or in "
                "check, prepare or run settings, their own or their file's "
                "\"base\", so they are separate builds, usually on "
                "purpose. Each config after the first shows how it "
                "differs from the first.", ""]
        for g in near:
            first = rows[g["configs"][0]]
            out.append(f"Configure fingerprint "
                       f"`{g['configure_fingerprint'][:12]}`, "
                       f"{len(g['configs'])} configs:")
            out.append(f"- {where(first)} {describe(first)}")
            for i in g["configs"][1:]:
                row = rows[i]
                diff = ", ".join(
                    f"{k} `{json.dumps(v)}` "
                    f"(first: `{json.dumps(first['after'][k])}`)"
                    for k, v in row["after"].items()
                    if v != first["after"][k])
                out.append(f"- {where(row)} {args_text(row)}: "
                           f"{'differs in ' + diff if diff else 'same'}")
            out.append("")
        out += ["</details>", ""]
    for status, title in (("unique", "Unique configs"),
                          ("failed", "Configure failed")):
        some = [row for row in rows if row["status"] == status]
        if not some:
            continue
        out += [f"<details><summary>{title} ({len(some)})</summary>", ""]
        for row in some:
            err = f" ({row['error']})" if row.get("error") else ""
            out.append(f"- {where(row)} {describe(row)}{err}")
        out += ["", "</details>", ""]
    return "\n".join(out) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(
        description="Report configs that build and test the same thing.")
    p.add_argument("json", nargs="+", metavar="CONFIGS.json",
                   help="config files in parallel-make-check.py format; "
                        "earlier files and configs cover later ones")
    p.add_argument("-o", "--out", default="duplicate-configs",
                   help="output dir (default: duplicate-configs)")
    p.add_argument("--threads", type=int, default=pmc.nproc(),
                   help="configures run at once (default: nproc)")
    p.add_argument("--runs-on", metavar="RUNNER",
                   help="only the files whose \"base\" has this \"runs_on\" "
                        "(default: every file)")
    opts = p.parse_args()
    out = Path(opts.out)
    for sub in ("fingerprints", "logs"):
        (out / sub).mkdir(parents=True, exist_ok=True)

    start = time.monotonic()
    rows = []
    files = []
    for path in opts.json:
        entry, file_rows = configure_file(path, opts.runs_on, opts.threads,
                                          out)
        if entry:
            files.append(entry)
            rows += file_rows
    if not files:
        sys.exit(f"no file has \"runs_on\": \"{opts.runs_on}\"")
    groups, skips, same_configure = group(rows)
    data = {
        "version": VERSION,
        "wolfssl": first_line(["git", "-C", str(pmc.SRCDIR), "log", "-1",
                               "--format=%h %s"]),
        "host": {"os": os_name(), "arch": os.uname().machine,
                 "cc": first_line([os.environ.get("CC", "gcc"),
                                   "--version"]),
                 "autoconf": first_line(["autoconf", "--version"])},
        "files": files,
        "minutes": (time.monotonic() - start) / 60,
        "threads": opts.threads,
        "configs": rows,
        "groups": groups,
        "skips": skips,
        "same_configure": same_configure,
    }
    (out / "duplicate-configs.json").write_text(
        json.dumps(data, indent=1) + "\n")
    md = report(data)
    (out / "report.md").write_text(md)
    print(md)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
