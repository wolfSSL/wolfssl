#!/usr/bin/env python3
# Build and "make check" a set of configurations, each in its own out-of-tree
# (VPATH) build directory, on a pool of worker threads (default: one per
# CPU); each thread takes the next pending config as soon as it is free.
# The final summary reports how efficiently the pool used the machine
# (thread occupancy and CPU utilization).
#
# The configurations come from a JSON file ("-" for stdin): a list of
# objects, one per configuration. Recognized keys, all optional except
# "name" (unknown keys are an error, so typos do not pass silently):
#
#   name       unique identifier; the config builds in build-<name>/
#              ("aux" and "test" are reserved: build-aux/, build-test/)
#   configure  list of extra ./configure arguments
#   cc         compiler passed to configure as CC=, overriding --cc
#              ("" leaves CC entirely to configure / the environment)
#   cflags     CFLAGS for make, replacing the ones configure chose and
#              overriding --cflags
#   extra_cflags  CFLAGS added to the ones configure chose rather than
#              replacing them, overriding --extra-cflags ("" opts out of
#              the --extra-cflags default)
#   ldflags    LDFLAGS for make, overriding --ldflags
#   minutes    expected duration, from the Minutes column of a previous
#              run's summary (default 1.0). Schedule weight only - configs
#              run longest-first and --shard balances shards by it; a stale
#              value just packs the schedule a little worse, but a run
#              whose measured time lands more than +/-50% away from it
#              draws a warning (never a failure) so it is easy to spot
#              and update.
#   user_settings  header staged as <builddir>/user_settings.h before
#              configure (path relative to the source root); pair it with
#              --enable-usersettings in "configure"
#   check      false skips the make-check phase entirely (default true)
#   prepare    list of argv lists run in the build dir before configure
#   run        list of argv lists run in the build dir after the build and
#              checks, e.g. [["wolfcrypt/test/testwolfcrypt"]]
#   comment    ignored; JSON has no comment syntax, so notes go here
#
# The pool is not wolfSSL-specific; these keys let any command ride it:
#
#   build      false skips configure/make/check, so the config is just its
#              prepare+run commands (default true). Use it to run an
#              arbitrary command across the pool.
#   netns      true runs each command under "bwrap --unshare-net" (its own
#              network namespace), so parallel network tests can't collide
#              on ports (default false; needs bubblewrap).
#   shards     fan the config out into N instances run as separate jobs,
#              each with $SHARD (1..N) and $SHARDS=N in its environment and
#              its own build-<name>-<k> dir, so a command can split work
#              N ways (default 1). The pool (--threads) still bounds how
#              many run at once, so N>threads load-balances dynamically.
#
# For example:
#
#   [
#     {"name": "default"},
#     {"name": "all-asan", "configure": ["--enable-all"],
#      "cflags": "-fsanitize=address", "ldflags": "-fsanitize=address"}
#   ]
#
# Shared setup: instead of a bare list, the top level may be an object
#
#   {"base": {...}, "configs": [...]}
#
# where "base" carries keys common to every config. List keys (configure,
# prepare, run) are prepended to each config's own; any other key is a
# default the config may override. This keeps one long shared flag list in
# a single place instead of repeating it per config:
#
#   {"base": {"configure": ["--enable-cryptocb", "--enable-ecc"]},
#    "configs": [
#      {"name": "ecc", "configure": ["CPPFLAGS=-DWOLF_CRYPTO_CB_ONLY_ECC"]},
#      {"name": "rsa", "configure": ["CPPFLAGS=-DWOLF_CRYPTO_CB_ONLY_RSA"]}
#   ]}
#
# "base" may also set "runs_on", the runs-on of the CI job that runs the
# file. It does not change the build here; check-workflows.py checks that
# the job matches it.
#
# Driven by CI workflows, which keep their config lists next to the
# invocation (see .github/workflows/smoke-test.yml), but also runnable
# locally - copy the JSON block out of the workflow into a file:
#
#   .github/scripts/parallel-make-check.py configs.json     # all configs
#   .github/scripts/parallel-make-check.py configs.json default all-asan
#   .github/scripts/parallel-make-check.py --list configs.json
#
# Concurrent "make check" runs are safe because the test scripts re-exec
# themselves under "bwrap --unshare-net" when bubblewrap is installed (one
# network namespace each) and the remaining test outputs land in the build
# directory; see --private-dir for the exception.
#
# The first failing config aborts the others (pending configs are skipped,
# in-flight ones get SIGTERM, then SIGKILL after a 10 s grace period) so CI
# fails fast; pass --no-fail-fast to run everything and report every
# failure.
#
# --timeout bounds each config's own wall time. Without it a wedged config
# runs until the CI job's timeout-minutes kills the whole job, which loses
# every other config's result and skips any "upload logs on failure" step,
# since a job timeout cancels rather than fails. With it only the wedged
# config dies, as a failure, and its make-check.log is still reported.
# --deadline bounds the whole run from the script's start, so it also stops
# configs that started late; each one it cuts off reports "run deadline".

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import NoReturn

# The flags below are applied at make time only (never to ./configure) so
# autoconf feature detection is not poisoned by benign warnings in
# conftest probes. They are omitted entirely when empty so a plain config
# keeps the configure-chosen defaults. "cflags" replaces what configure
# chose, which drops wolfSSL's own warning set (configure puts -Wall
# -Wextra and the rest in CFLAGS); "extra_cflags" adds to it instead,
# since Makefile.am appends EXTRA_CFLAGS to AM_CFLAGS.
@dataclass
class Config:
    name: str
    configure: list[str] = field(default_factory=list)
    cc: str = ""
    cflags: str = ""
    extra_cflags: str = ""
    ldflags: str = ""
    minutes: float = 1.0
    user_settings: str = ""
    check: bool = True
    prepare: list[list[str]] = field(default_factory=list)
    run: list[list[str]] = field(default_factory=list)
    # Whether "minutes" was given in the JSON (vs the 1.0 default); only an
    # explicit estimate is checked for >50% drift against the real time.
    minutes_provided: bool = False
    # Generic-command extensions. Defaults keep a config behaving as a
    # wolfSSL build. With build=false a config is just its prepare+run
    # commands (no configure/make/check), so any command can ride the pool.
    build: bool = True
    # netns=true runs each command under "bwrap --unshare-net" so parallel
    # network tests can't collide on ports (same isolation as the .test scripts).
    netns: bool = False
    # shards>1 fans the config out into that many instances, each run with
    # $SHARD (1..N) and $SHARDS=N in its environment so the command can pick
    # its slice of the work; each instance gets its own build-<name>-<k> dir.
    shards: int = 1
    # Extra environment for the commands (set by the shard fan-out).
    env: dict[str, str] = field(default_factory=dict)

SRCDIR = Path(__file__).resolve().parents[2]
ON_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"
# Used by configs with "netns": true to give each command its own network
# namespace (so parallel network tests can't collide on ports).
BWRAP = shutil.which("bwrap")
print_lock = threading.Lock()

# Fail-fast state: the first failure sets stop_event (under fail_lock, so
# exactly one config is reported as the origin) and kills the other
# workers' in-flight process groups.
stop_event = threading.Event()
deadline_event = threading.Event()
fail_lock = threading.Lock()
live_procs: set[subprocess.Popen] = set()
# Processes the --deadline sweep signalled while they were still running.
deadline_killed: set[subprocess.Popen] = set()
procs_lock = threading.Lock()


def kill_group(p: subprocess.Popen, sig: signal.Signals) -> None:
    # Every subprocess starts its own session, so signalling the process
    # group takes down the whole make/test tree under it.
    try:
        os.killpg(p.pid, sig)
    except (ProcessLookupError, PermissionError):
        try:
            p.send_signal(sig)
        except ProcessLookupError:
            pass


def abort_others(for_deadline: bool = False) -> None:
    with procs_lock:
        procs = list(live_procs)
        if for_deadline:
            deadline_killed.update(p for p in procs if p.poll() is None)
    for p in procs:
        kill_group(p, signal.SIGTERM)
    # Bounded escalation: SIGKILL whatever ignored the SIGTERM, so
    # fail-fast cannot hang behind a test that traps/ignores SIGTERM.
    deadline = time.monotonic() + 10
    while any(p.poll() is None for p in procs):
        if time.monotonic() > deadline:
            for p in procs:
                if p.poll() is None:
                    kill_group(p, signal.SIGKILL)
            break
        time.sleep(0.2)


def wait_bounded(p: subprocess.Popen,
                 deadline: float | None) -> tuple[int, bool]:
    # Wait for p, but no longer than deadline (a time.monotonic() value;
    # None waits forever). On expiry kill the process group like
    # abort_others() does - SIGTERM, then SIGKILL after a 10 s grace - so a
    # test that traps SIGTERM cannot outlive its timeout. Returns the exit
    # status and whether the deadline ended the wait.
    try:
        if deadline is None:
            return p.wait(), False
        return p.wait(timeout=max(0.0, deadline - time.monotonic())), False
    except subprocess.TimeoutExpired:
        kill_group(p, signal.SIGTERM)
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            kill_group(p, signal.SIGKILL)
            p.wait()
        return -1, True
    except KeyboardInterrupt:
        kill_group(p, signal.SIGTERM)
        raise


def nproc() -> int:
    # Like nproc(1): CPUs usable by this process, falling back to all online.
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:
        return os.cpu_count() or 1


# Every recognized config key (and every key allowed inside "base").
CONFIG_KEYS = {"name", "configure", "cc", "cflags", "extra_cflags",
               "ldflags", "minutes", "user_settings", "check", "prepare",
               "run", "comment", "build", "netns", "shards"}
# Keys about the whole file, allowed only inside "base".
FILE_KEYS = {"runs_on"}
# List-valued keys are concatenated (base first) when merging "base" into a
# config; every other key is a default the config overrides.
MERGE_LIST_KEYS = ("configure", "prepare", "run")


def merge_base(base: dict, entry: dict) -> dict:
    if not base:
        return entry
    merged = dict(base)
    for key, value in entry.items():
        if key in MERGE_LIST_KEYS:
            merged[key] = list(base.get(key, [])) + list(value)
        else:
            merged[key] = value
    return merged


def load_configs(opts: argparse.Namespace,
                 error: Callable[[str], NoReturn]) -> list[Config]:
    try:
        if opts.json == "-":
            entries = json.load(sys.stdin)
        else:
            entries = json.loads(Path(opts.json).read_text())
    except (OSError, ValueError) as e:
        error(f"{opts.json}: {e}")
    # Two top-level shapes: a bare list of configs, or an object
    # {"base": {...}, "configs": [...]} whose "base" keys are shared by every
    # config (list keys prepended, other keys overridable defaults).
    base: dict = {}
    if isinstance(entries, dict):
        unknown_top = set(entries) - {"base", "configs"}
        if unknown_top:
            error(f"{opts.json}: unknown top-level key(s): "
                  f"{' '.join(sorted(unknown_top))}")
        base = entries.get("base", {})
        if not isinstance(base, dict):
            error(f"{opts.json}: \"base\" must be an object")
        if "name" in base:
            error(f"{opts.json}: \"base\" must not set \"name\"")
        unknown = set(base) - CONFIG_KEYS - FILE_KEYS
        if unknown:
            error(f"{opts.json}: unknown key(s) in \"base\": "
                  f"{' '.join(sorted(unknown))}")
        if not isinstance(base.get("runs_on", ""), str):
            error(f"{opts.json}: \"runs_on\" in \"base\" must be a string")
        for key in MERGE_LIST_KEYS:
            if key in base and not isinstance(base[key], list):
                error(f"{opts.json}: \"{key}\" in \"base\" must be a list")
        entries = entries.get("configs", [])
    if not isinstance(entries, list):
        error(f"{opts.json}: expected a JSON list of config objects")
    configs = []
    for entry in entries:
        if not isinstance(entry, dict):
            error(f"{opts.json}: config entries must be objects: {entry!r}")
        unknown = set(entry) - CONFIG_KEYS
        if unknown:
            error(f"{opts.json}: unknown key(s) in {entry.get('name', entry)!r}: "
                  f"{' '.join(sorted(unknown))}")
        entry = merge_base(base, entry)
        name = entry.get("name")
        if not isinstance(name, str) or not name or "/" in name:
            error(f"{opts.json}: every config needs a \"name\" usable as a "
                  f"directory suffix: {entry!r}")
        # build-<name> dirs that are not ours to wipe: build-aux/ is
        # autotools' aux-script dir (autogen.sh), build-test/ a legacy
        # build dir (.gitignore).
        if name in ("aux", "test"):
            error(f"{opts.json}: reserved config name {name!r}: build-{name}/ "
                  f"belongs to other tooling")
        if any(cfg.name == name for cfg in configs):
            error(f"{opts.json}: duplicate config name {name!r}")
        configure = entry.get("configure", [])
        if not (isinstance(configure, list)
                and all(isinstance(a, str) for a in configure)):
            error(f"{opts.json}: \"configure\" must be a list of argument "
                  f"strings in {name!r}")
        for key in ("cflags", "extra_cflags", "ldflags"):
            if not isinstance(entry.get(key, ""), str):
                error(f"{opts.json}: \"{key}\" must be a string in {name!r}")
        if entry.get("cflags") == "" and not opts.cflags:
            warn(f"{opts.json}: empty \"cflags\" in {name!r} has no effect "
                 f"without --cflags; \"extra_cflags\": \"\" opts out of "
                 f"--extra-cflags")
        minutes = entry.get("minutes", 1.0)
        if isinstance(minutes, bool) or not isinstance(minutes, (int, float)) \
                or minutes < 0:
            error(f"{opts.json}: \"minutes\" must be a non-negative number "
                  f"in {name!r}")
        user_settings = entry.get("user_settings", "")
        if not isinstance(user_settings, str):
            error(f"{opts.json}: \"user_settings\" must be a path string "
                  f"in {name!r}")
        check = entry.get("check", True)
        if not isinstance(check, bool):
            error(f"{opts.json}: \"check\" must be a boolean in {name!r}")
        for key in ("build", "netns"):
            if not isinstance(entry.get(key, False), bool):
                error(f"{opts.json}: \"{key}\" must be a boolean in {name!r}")
        shards = entry.get("shards", 1)
        if isinstance(shards, bool) or not isinstance(shards, int) or shards < 1:
            error(f"{opts.json}: \"shards\" must be an integer >= 1 in {name!r}")
        cc = entry.get("cc", opts.cc or "")
        if not isinstance(cc, str):
            error(f"{opts.json}: \"cc\" must be a string in {name!r}")
        for key in ("prepare", "run"):
            cmds = entry.get(key, [])
            if not (isinstance(cmds, list)
                    and all(isinstance(cmd, list) and cmd
                            and all(isinstance(a, str) for a in cmd)
                            for cmd in cmds)):
                error(f"{opts.json}: \"{key}\" must be a list of argv lists "
                      f"in {name!r}")
        configs.append(Config(name, list(configure), cc,
                              entry.get("cflags", opts.cflags),
                              entry.get("extra_cflags", opts.extra_cflags),
                              entry.get("ldflags", opts.ldflags),
                              float(minutes), user_settings, check,
                              list(entry.get("prepare", [])),
                              list(entry.get("run", [])),
                              minutes_provided="minutes" in entry,
                              build=entry.get("build", True),
                              netns=entry.get("netns", False),
                              shards=shards))
    if not configs:
        error(f"{opts.json}: no configs")
    return configs


def privatize_dirs(bdir: Path, dirs: list[str]) -> None:
    # Replace build-tree symlinks into the source tree with private
    # per-build-dir copies: tests that write into these directories would
    # otherwise write through the symlink into the shared source tree and
    # race with the other parallel checks. Runs after the build steps so
    # that build rules which (re)create the symlinks have already run.
    for name in dirs:
        d = bdir / name
        if d.is_symlink():
            d.unlink()
            shutil.copytree(SRCDIR / name, d, symlinks=True)


def gh_escape(data: str) -> str:
    # Percent-encode workflow-command data (GitHub's documented encoding)
    # so a stray %, CR or LF - e.g. from a config name or step out of the
    # JSON - can't truncate the command or be parsed as a second one.
    return data.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def gh_prop(value: str) -> str:
    # A workflow-command property value (file=) escapes ":" and "," on top
    # of the data set above.
    return gh_escape(value).replace(":", "%3A").replace(",", "%2C")


# A ::warning::/::error:: with no file= is pinned by GitHub to the .github
# directory (a dead link). Point annotations at the workflow file that
# carries this config list; GITHUB_WORKFLOW_REF is "owner/repo/path@ref".
def gh_file_prop() -> str:
    ref = os.environ.get("GITHUB_WORKFLOW_REF", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    prefix = f"{repo}/"
    if repo and ref.startswith(prefix):
        path = ref[len(prefix):].rsplit("@", 1)[0]
        if path:
            return f" file={gh_prop(path)}"
    return ""


GH_FILE_PROP = gh_file_prop()


def dump(title: str, path: Path) -> None:
    # ::group:: is a workflow command; escape its title like warn() does.
    print(f"::group::{gh_escape(title)}" if ON_GITHUB else f"==== {title} ====")
    try:
        sys.stdout.write(path.read_text(errors="replace"))
    except OSError as e:
        print(e)
    if ON_GITHUB:
        print("::endgroup::")
    sys.stdout.flush()


def warn(msg: str) -> None:
    # GitHub surfaces ::warning:: as an annotation at the top of the run;
    # locally it is just a line. Informational only - never fails the run.
    print(f"::warning{GH_FILE_PROP}::{gh_escape(msg)}" if ON_GITHUB
          else f"WARNING: {msg}")


def stale_estimate(cfg: Config, minutes: float) -> bool:
    # "minutes" is only a scheduling estimate (configs run longest-first;
    # --shard balances by it), never a pass/fail bound. Flag a finished
    # config whose real time drifted past +/-50% of an explicitly given
    # estimate so stale values - which pack the schedule worse - are easy
    # to find and update. Configs that omit "minutes" ride the 1.0 default
    # placeholder and are left alone.
    return (cfg.minutes_provided
            and not 0.5 * cfg.minutes <= minutes <= 1.5 * cfg.minutes)


def aborted_by_failure(opts: argparse.Namespace) -> bool:
    # True when fail-fast stopped the run for a real failure.
    return (opts.fail_fast and stop_event.is_set()
            and not deadline_event.is_set())


def failed_step(label: str) -> str:
    return label.removeprefix("run deadline in ").removeprefix("timeout in ")


def run_config(cfg: Config, opts: argparse.Namespace) -> tuple[str | None,
                                                               float]:
    if aborted_by_failure(opts):
        return "aborted", 0.0
    if opts.run_deadline is not None and time.monotonic() >= opts.run_deadline:
        return "run deadline before start", 0.0
    bdir = SRCDIR / f"build-{cfg.name}"
    if bdir.exists():
        shutil.rmtree(bdir)
    bdir.mkdir()
    configure = [str(SRCDIR / "configure")] + cfg.configure
    if cfg.cc:
        configure.append(f"CC={cfg.cc}")
    flags = [f"CFLAGS={cfg.cflags}"] if cfg.cflags else []
    flags += [f"EXTRA_CFLAGS={cfg.extra_cflags}"] if cfg.extra_cflags else []
    flags += [f"LDFLAGS={cfg.ldflags}"] if cfg.ldflags else []
    # No -j here: wolfSSL's configure enables make's jobserver by default
    # (AX_AM_JOBSERVER adds AM_MAKEFLAGS += -j<nproc+1>), and that explicit
    # -j on every automake sub-make overrides whatever the top-level make
    # was given, so a -j here would only schedule the outermost recursion
    # hop. Measured across this pool, the jobserver default also utilizes
    # the CPUs better than a capped -j (configs' serial phases - configure,
    # link - get backfilled by other configs' compile jobs).
    make = ["make"] + flags
    steps: list[tuple[str, list[str] | Callable[[], object]]] = []
    if cfg.user_settings:
        # Staged before configure; --enable-usersettings builds pick it up
        # from the build dir via the default include path.
        steps.append((f"stage {cfg.user_settings}",
                      lambda: shutil.copy(SRCDIR / cfg.user_settings,
                                          bdir / "user_settings.h")))
    steps += [(" ".join(cmd), cmd) for cmd in cfg.prepare]
    if cfg.build:
        steps.append(("configure", configure))
        if not opts.configure_only:
            steps.append(("make", make))
        if cfg.check:
            # Prebuild the check programs without running any tests so
            # "make check" below is pure test execution.
            steps += [("make check TESTS=", make + ["check", "TESTS="])]
        if cfg.check or cfg.run:
            steps += [("private dirs",
                       lambda: privatize_dirs(bdir, opts.private_dir))]
        if cfg.check:
            steps += [("make check", ["make"] + flags + ["check"])]
    steps += [(" ".join(cmd), cmd) for cmd in cfg.run]
    # With "netns", each command runs in its own network namespace; --chdir
    # keeps the build dir as cwd inside the sandbox. CAP_NET_ADMIN lets the
    # command configure that netns (bring interfaces up, add addresses).
    netns = ([BWRAP, "--unshare-net", "--cap-add", "CAP_NET_ADMIN",
              "--dev-bind", "/", "/", "--chdir", str(bdir)]
             if cfg.netns and BWRAP else [])
    failed: str | None = None
    start = time.monotonic()
    # Budget for the whole step sequence, not per step: the total is what
    # has to stay under the CI job's timeout-minutes.
    deadline = start + opts.timeout * 60 if opts.timeout else None
    run_binds = opts.run_deadline is not None \
        and (deadline is None or opts.run_deadline <= deadline)
    if run_binds:
        deadline = opts.run_deadline
    log = bdir / "make-check.log"

    def record_failure(step: str) -> str:
        # Under fail-fast the first failure aborts the others, and failures
        # after an abort that a failure began are reported as aborted.
        if not opts.fail_fast:
            return step
        with fail_lock:
            first = not stop_event.is_set()
            stop_event.set()
        if first:
            abort_others()
        return step if first or deadline_event.is_set() else "aborted"

    def deadline_failure(label: str) -> str:
        # Every config the deadline cuts off keeps its own label and log.
        if opts.fail_fast:
            with fail_lock:
                first = not stop_event.is_set()
                deadline_event.set()
                stop_event.set()
            if first:
                abort_others(for_deadline=True)
        return label

    with open(log, "w") as logf:
        for step, cmd in steps:
            if run_binds and time.monotonic() >= opts.run_deadline \
                    and not aborted_by_failure(opts):
                print(f"+ skipped: {step} after --deadline="
                      f"{opts.deadline:g} min", file=logf, flush=True)
                failed = deadline_failure(f"run deadline before {step}")
                break
            if opts.fail_fast and stop_event.is_set():
                failed = "aborted"
                break
            if callable(cmd):
                try:
                    cmd()
                except Exception as e:  # one config's bug, not the run's
                    print(f"+ {step}: {e!r}", file=logf, flush=True)
                    failed = record_failure(step)
                    break
                continue
            cmd = netns + cmd
            print(f"+ {' '.join(cmd)}", file=logf, flush=True)
            # stdin=DEVNULL so a test that reads stdin sees EOF (as in CI)
            # instead of blocking forever on an interactive/socket stdin.
            proc = subprocess.Popen(cmd, cwd=bdir, stdout=logf,
                                    stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL,
                                    env={**os.environ, **cfg.env},
                                    start_new_session=True)
            with procs_lock:
                live_procs.add(proc)
            if opts.fail_fast and stop_event.is_set():
                # Close the race with abort_others(): if its sweep ran
                # between our stop_event check above and the registration
                # just now, this process escaped the sweep - kill it
                # ourselves (the wait() below then reaps it), escalating
                # like the sweep does if SIGTERM is ignored.
                if deadline_event.is_set():
                    deadline_killed.add(proc)
                kill_group(proc, signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    kill_group(proc, signal.SIGKILL)
            try:
                rc, timed_out = wait_bounded(proc, deadline)
            finally:
                with procs_lock:
                    live_procs.discard(proc)
            if run_binds and (timed_out or proc in deadline_killed) \
                    and not aborted_by_failure(opts):
                print(f"+ killed: {step} hit --deadline={opts.deadline:g} "
                      f"min", file=logf, flush=True)
                failed = deadline_failure(f"run deadline in {step}")
                break
            if timed_out:
                print(f"+ killed: {step} exceeded --timeout={opts.timeout:g} "
                      f"min", file=logf, flush=True)
                failed = record_failure(f"timeout in {step}")
                break
            if rc != 0:
                failed = record_failure(step)
                break
    minutes = (time.monotonic() - start) / 60
    with print_lock:
        if failed == "aborted":
            print(f"{cfg.name}: aborted (fail-fast) [{minutes:.1f} min]")
            sys.stdout.flush()
        elif not failed:
            # One line per passing config; the full logs would bloat the CI
            # log (they stay in build-<name>/make-check.log).
            print(f"{cfg.name}: pass [{minutes:.1f} min]")
            if stale_estimate(cfg, minutes):
                warn(f"{cfg.name}: ran {minutes:.1f} min but \"minutes\" "
                     f"says {cfg.minutes:g} (>50% off) - update it in the "
                     f"config JSON")
            sys.stdout.flush()
        else:
            dump(f"{cfg.name}: FAIL ({failed}) [{minutes:.1f} min]", log)
            if failed_step(failed) == "configure":
                dump(f"{cfg.name}: config.log", bdir / "config.log")
            elif failed_step(failed) == "make check":
                dump(f"{cfg.name}: test-suite.log", bdir / "test-suite.log")
    return failed, minutes


def summarize(results: list[tuple[Config, str | None, float]],
              wall_min: float, cpu_min: float, nthreads: int) -> None:
    lines = ["| Config | Result | Minutes |", "|---|---|---|"]
    for cfg, failed, minutes in results:
        # Literal emoji, not GitHub :shortcodes:, so the status renders in the
        # plain stdout log too - shortcodes only expand on GitHub's Markdown
        # surfaces (the step summary), not in the console log this also prints.
        if failed == "aborted":
            ok = "\N{HEAVY MINUS SIGN} aborted (fail-fast)"
        elif failed:
            ok = f"\N{CROSS MARK} FAIL ({failed})"
        else:
            ok = "\N{WHITE HEAVY CHECK MARK} pass"
            if stale_estimate(cfg, minutes):
                # Non-fatal nudge mirroring the per-config warning, kept in
                # the summary next to the Minutes value to copy over.
                ok += (f' \N{WARNING SIGN}\uFE0F "minutes" {cfg.minutes:g} is >50% off, '
                       f"update to ~{minutes:.1f}")
        lines.append(f"| {cfg.name} | {ok} | {minutes:.1f} |")
    # Two views of how efficiently the pool used the machine: thread
    # occupancy is the time the workers spent running configs out of the
    # thread-minutes available (a long config left for last idles the other
    # workers and drags it down); CPU utilization is the CPU time the build
    # and test children actually consumed out of the CPU-minutes available
    # (serial configure/link/test phases show up here).
    busy_min = sum(minutes for _, _, minutes in results)
    ncpu = nproc()
    thread_min = wall_min * nthreads
    cpu_avail = wall_min * ncpu
    # Guard the ratios against a zero wall time (e.g. every job a no-op, which
    # can happen when there are more shards than work) so the line never
    # divides by zero.
    occupancy = 100 * busy_min / thread_min if thread_min else 0
    cpu_util = 100 * cpu_min / cpu_avail if cpu_avail else 0
    lines += [
        "",
        f"{len(results)} configs in {wall_min:.1f} min on {nthreads} "
        f"threads / {ncpu} CPUs: "
        f"thread occupancy {occupancy:.0f}% "
        f"({busy_min:.1f} of {thread_min:.1f} thread-min), "
        f"CPU utilization {cpu_util:.0f}% "
        f"({cpu_min:.1f} of {cpu_avail:.1f} CPU-min)",
    ]
    table = "\n".join(lines)
    print(table)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            print(f"### make check\n\n{table}", file=f)


def shard_instances(cfg: Config) -> list[Config]:
    # A config that asks for shards>1 becomes that many independent jobs: each
    # gets its index as $SHARD (1..N) / $SHARDS=N and its own build-<name>-<k>
    # dir, so its command can run one slice of the work. A config with the
    # default shards=1 is left as a single unchanged job.
    if cfg.shards <= 1:
        return [cfg]
    return [replace(cfg, name=f"{cfg.name}-{k}", shards=1,
                    env={**cfg.env, "SHARD": str(k), "SHARDS": str(cfg.shards)})
            for k in range(1, cfg.shards + 1)]


def arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Build and make check every configuration from a JSON "
                    "file in its own out-of-tree build directory, in "
                    "parallel.")
    p.add_argument("json", metavar="CONFIGS.json",
                   help="JSON list of configs (see the script header for "
                        "the format), or - for stdin")
    p.add_argument("configs", nargs="*", metavar="NAME",
                   help="configs to run (default: all)")
    p.add_argument("--list", action="store_true", help="list configs")
    p.add_argument("--threads", type=int, default=nproc(),
                   help="worker threads; each takes the next pending config "
                        "when it is free (default: nproc)")
    p.add_argument("--shard", metavar="K/N",
                   help="run only the K-th (1-based) of N shards; configs "
                        "are dealt to shards greedily by descending "
                        "\"minutes\" so the shards' totals come out even")
    p.add_argument("--fail-fast", action=argparse.BooleanOptionalAction,
                   default=True,
                   help="abort everything after the first failing config: "
                        "pending configs are skipped and in-flight ones "
                        "killed (--no-fail-fast runs everything and "
                        "reports every failure)")
    p.add_argument("--timeout", type=float, default=0, metavar="MINUTES",
                   help="kill a config that has run this long and report it "
                        "as a failure, instead of letting it wedge until the "
                        "CI job's own timeout takes down the whole job and "
                        "every other config's result with it (default: 0, "
                        "no limit). Set it well above the slowest config's "
                        "normal time - this catches hangs, not slowness")
    p.add_argument("--deadline", type=float, default=0, metavar="MINUTES",
                   help="wall-clock limit for the whole run, counted from "
                        "start: configs still running are killed and pending "
                        "ones fail without starting, so the summary and logs "
                        "come out before the CI job's timeout-minutes, "
                        "including for a config that started late "
                        "(default: 0, no limit)")
    p.add_argument("--cc", default="ccache gcc" if shutil.which("ccache")
                   else None,
                   help="compiler passed to configure as CC= for configs "
                        "that do not set their own \"cc\"")
    p.add_argument("--cflags", default="",
                   help="CFLAGS for configs that do not set their own")
    p.add_argument("--extra-cflags", default="",
                   help="CFLAGS added to the ones configure chose, for "
                        "configs that do not set their own "
                        "\"extra_cflags\": keeps wolfSSL's warning set in "
                        "force instead of replacing it like --cflags")
    p.add_argument("--ldflags", default="",
                   help="LDFLAGS for configs that do not set their own")
    p.add_argument("--private-dir", action="append", default=[],
                   metavar="DIR",
                   help="give each build dir a private copy of this "
                        "symlinked source directory before make check and "
                        "the run commands, for tests that write into it "
                        "(repeatable)")
    p.add_argument("--build-only", action="store_true",
                   help="build every config but skip the make-check phase "
                        "and any post-build \"run\" commands: the compile "
                        "still populates ccache, which is the point when "
                        "seeding a shared cache on a schedule")
    p.add_argument("--configure-only", action="store_true",
                   help="stop each config after configure: no make, make "
                        "check or \"run\" commands. The build dirs keep "
                        "what configure wrote")
    p.add_argument("--results", metavar="FILE",
                   help="write a JSON object to FILE that maps the name of "
                        "each config run to its failure, or null if it "
                        "passed")
    return p


def main() -> int:
    p = arg_parser()
    opts = p.parse_args()
    if opts.timeout < 0:
        p.error("--timeout must be a non-negative number of minutes")
    if opts.deadline < 0:
        p.error("--deadline must be a non-negative number of minutes")
    opts.run_deadline = (time.monotonic() + opts.deadline * 60
                         if opts.deadline else None)

    all_configs = load_configs(opts, p.error)
    if opts.build_only or opts.configure_only:
        # Pure build: drop the check phase (and post-build "run" steps) for
        # every config. The compile alone fully populates ccache, so a
        # scheduled --build-only pass on the default branch warms the
        # shared cache that PR runs restore, without spending time on tests.
        for cfg in all_configs:
            cfg.check = False
            cfg.run = []
            if opts.configure_only:
                # Configure time says nothing about a full run's "minutes".
                cfg.minutes_provided = False
    selected = all_configs
    if opts.configs:
        by_name = {cfg.name: cfg for cfg in all_configs}
        unknown = [n for n in opts.configs if n not in by_name]
        if unknown:
            p.error(f"unknown config(s): {' '.join(unknown)}")
        selected = [by_name[n] for n in opts.configs]

    # Longest first, so the heavyweights never straggle on an otherwise
    # idle machine. Stable: configs without "minutes" keep list order.
    selected = sorted(selected, key=lambda cfg: -cfg.minutes)
    if opts.shard:
        try:
            k, n = map(int, opts.shard.split("/"))
        except ValueError:
            k = n = 0
        if not 1 <= k <= n:
            p.error(f"--shard: expected K/N with 1 <= K <= N, "
                    f"got {opts.shard!r}")
        # Greedy multiway partition: longest first into the least-loaded
        # shard. Deterministic; if the "minutes" are accurate, the worst
        # shard ends up within about one config's minutes of optimal.
        shards, loads = [[] for _ in range(n)], [0.0] * n
        for cfg in selected:
            i = loads.index(min(loads))
            shards[i].append(cfg)
            loads[i] += cfg.minutes
        selected = shards[k - 1]

    # Replace each config with its shard instances (a no-op for shards=1),
    # then re-sort so the pool still takes the longest jobs first. Done after
    # --shard so a CI-level split and in-job fan-out compose.
    expanded = []
    for cfg in selected:
        expanded.extend(shard_instances(cfg))
    expanded.sort(key=lambda cfg: -cfg.minutes)
    selected = expanded

    # A fanned-out name (<name>-<k>) could collide with another config's name,
    # which would make two jobs share a build-<name> dir and race. Catch it,
    # like the duplicate-name check in load_configs.
    names = [cfg.name for cfg in selected]
    dups = sorted({n for n in names if names.count(n) > 1})
    if dups:
        p.error(f"config names collide after shard fan-out: {' '.join(dups)}")

    # netns needs bwrap; without it commands silently share the host network
    # namespace and parallel network tests collide on ports. On CI that silent
    # degradation is a misconfiguration, so fail loudly; locally just warn and
    # let the run fall back to the shared namespace. --list needs neither bwrap
    # nor a netns, so never block it.
    if not opts.list and any(cfg.netns for cfg in selected) and not BWRAP:
        msg = ("netns requested but bwrap not found; install bubblewrap "
               "(without it commands share the host network namespace and "
               "collide on ports)")
        if ON_GITHUB:
            p.error(msg)
        warn(f"{msg}; falling back to the shared namespace")

    if opts.list:
        for cfg in selected:
            print(f"{cfg.name} [{cfg.minutes:g} min]: "
                  f"{' '.join(cfg.configure)}")
        return 0
    if not selected:
        print(f"shard {opts.shard}: no configs to run")
        return 0

    if any(cfg.build for cfg in selected) and not (SRCDIR / "configure").exists():
        proc = subprocess.Popen(["./autogen.sh"], cwd=SRCDIR,
                                start_new_session=True)
        rc, timed_out = wait_bounded(proc, opts.run_deadline)
        if timed_out:
            msg = f"autogen.sh hit --deadline={opts.deadline:g} min"
            print(f"::error{GH_FILE_PROP}::{gh_escape(msg)}"
                  if ON_GITHUB else msg)
            return 1
        if rc != 0:
            raise subprocess.CalledProcessError(rc, ["./autogen.sh"])

    nthreads = max(1, min(opts.threads, len(selected)))
    wall_start = time.monotonic()
    cpu_start = os.times()
    def run_one(cfg: Config) -> tuple[Config, str | None, float]:
        failed, minutes = run_config(cfg, opts)
        return cfg, failed, minutes

    with ThreadPoolExecutor(max_workers=nthreads) as pool:
        results = list(pool.map(run_one, selected))
    wall_min = (time.monotonic() - wall_start) / 60
    cpu_end = os.times()
    # os.times() child counters cover the waited-for configure/make
    # subprocesses of every worker thread.
    cpu_min = (cpu_end.children_user - cpu_start.children_user
               + cpu_end.children_system - cpu_start.children_system) / 60
    summarize(results, wall_min, cpu_min, nthreads)
    if opts.results:
        Path(opts.results).write_text(json.dumps(
            {cfg.name: failure for cfg, failure, _ in results}) + "\n")
    failed = [cfg.name for cfg, failure, _ in results
              if failure and failure != "aborted"]
    aborted = sum(1 for _, failure, _ in results if failure == "aborted")
    if failed or aborted:
        msg = f"make check failed for: {' '.join(failed)}" if failed \
            else "aborted without a recorded failure"
        if aborted:
            msg += f" ({aborted} config(s) aborted by fail-fast)"
        print(f"::error{GH_FILE_PROP}::{gh_escape(msg)}" if ON_GITHUB else msg)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
