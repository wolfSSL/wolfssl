#!/usr/bin/env python3
# Tests for check-workflows.py, parallel-make-check.py and
# find-duplicate-configs.py.
#
#   python3 -m unittest discover -s .github/scripts -p 'test_*.py'

import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parent
ACTIONS = SCRIPTS.parent / "actions"


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    # dataclasses look the module up while it loads.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


cw = load("check_workflows", SCRIPTS / "check-workflows.py")
deps = load("check_ci_deps", SCRIPTS / "check-ci-deps.py")
pmc = load("parallel_make_check", SCRIPTS / "parallel-make-check.py")


class AptModel(unittest.TestCase):
    def test_worst_cases(self):
        self.assertEqual(cw.apt_install_worst(2, budget=120), 175)
        self.assertEqual(cw.apt_install_worst(2, budget=600), 620)
        self.assertEqual(cw.apt_install_worst(2), 825)
        self.assertEqual(cw.apt_install_worst(**cw.CCACHE_APT), 345)
        inputs = {**cw.apt_defaults(), "ghcr-debs-tag": "ubuntu-24.04-full"}
        self.assertEqual(cw.apt_worst(inputs), 130 + 620)

    def test_matches_the_scripts(self):
        script = (ACTIONS / "install-apt-deps/apt-install.sh").read_text()
        for line in ("update_timeout=90", "install_timeout=300", "delay=5",
                     f'[ "$update_timeout" -le {cw.UPDATE_MAX} ]',
                     f'[ "$update_timeout" -ge {cw.UPDATE_MIN} ]',
                     f'[ "$install_timeout" -ge {cw.INSTALL_MIN} ]',
                     f"timeout -k {cw.KILL_GRACE} "):
            self.assertIn(line, script)
        ccache = (ACTIONS / "ccache-setup/action.yml").read_text()
        self.assertIn(f"--tries {cw.CCACHE_APT['tries']}", ccache)
        self.assertIn(f"--update-timeout {cw.CCACHE_APT['update']}", ccache)
        self.assertIn(f"--install-timeout {cw.CCACHE_APT['install']}", ccache)


APT = {"uses": "./.github/actions/install-apt-deps",
       "with": {"packages": "p", "ghcr-debs-tag": "ubuntu-24.04-full"}}


def errors(limit: object, steps: list) -> int:
    doc = {"jobs": {"j": {"timeout-minutes": limit, "steps": steps}}}
    # Keep the ::error lines out of a CI log, where they would annotate.
    with contextlib.redirect_stdout(io.StringIO()):
        return cw.check_timeouts(pathlib.Path("t.yml"), doc, cw.apt_defaults())


def run(opts: str) -> dict:
    return {"run": f".github/scripts/parallel-make-check.py {opts} c.json"}


class CheckTimeouts(unittest.TestCase):
    def test_setup(self):
        self.assertEqual(errors(15, [APT]), 0)
        self.assertEqual(errors(14, [APT]), 1)

    def test_conditional_setup(self):
        a = {**APT, "if": "inputs.p == 'a'"}
        b = {**APT, "if": "inputs.p == 'b'"}
        self.assertEqual(errors(15, [a, b]), 0)
        self.assertEqual(errors(27, [a, a]), 0)
        self.assertEqual(errors(26, [a, a]), 1)

    def test_direct_apt_install(self):
        call = {"run": "x/apt-install.sh --tries 2 \\\n"
                       "  --warn-only --budget 600 pkg || true"}
        self.assertEqual(errors(13, [call]), 0)
        self.assertEqual(errors(12, [call]), 1)
        bad = {"run": 'x/apt-install.sh --tries "$N"'}
        self.assertEqual(errors(60, [bad]), 1)

    def test_run_bounds(self):
        ok = run("--timeout=10 --deadline=20")
        self.assertEqual(errors(25, [ok]), 0)
        self.assertEqual(errors(24, [ok]), 1)
        self.assertEqual(errors(45, [ok, ok]), 0)
        self.assertEqual(errors(44, [ok, ok]), 1)
        self.assertEqual(errors(60, [run("--timeout=10")]), 1)
        two = {"run": ok["run"] + "\n" + ok["run"]}
        self.assertEqual(errors(45, [two]), 0)
        self.assertEqual(errors(44, [two]), 1)
        self.assertEqual(errors(60, [{"run": run("")["run"] + "\n"
                                              + ok["run"]}]), 1)
        self.assertEqual(errors(60, [run("--timeout=30 --deadline=20")]), 1)
        noted = {"run": "# parallel-make-check.py runs below\n" + ok["run"]}
        self.assertEqual(errors(25, [noted]), 0)
        self.assertEqual(errors(60, [run("--timeout=${{ m.t }} "
                                         "--deadline=20")]), 0)


class CheckConfigs(unittest.TestCase):
    def errors(self, runs_on: str, opts: str, top: object,
               name: str = ".github/configs/c.json") -> int:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".github/configs").mkdir(parents=True)
            (root / ".github/configs/c.json").write_text(json.dumps(top))
            run = (".github/scripts/parallel-make-check.py \\\n"
                   f"  --timeout=5 {opts} {name}")
            doc = {"jobs": {"j": {"runs-on": runs_on,
                                  "steps": [{"run": run}]}}}
            with contextlib.redirect_stdout(io.StringIO()):
                return cw.check_configs(pathlib.Path("t.yml"), doc, root)

    def test_runner(self):
        top = {"base": {"runs_on": "x"}, "configs": [{"name": "a"}]}
        self.assertEqual(self.errors("x", "", top), 0)
        self.assertEqual(self.errors("y", "", top), 1)
        self.assertEqual(self.errors("${{ matrix.os }}", "", top), 0)
        self.assertEqual(self.errors("x", "", [{"name": "a"}]), 1)
        self.assertEqual(self.errors("x", "", {"configs": [{"name": "a"}]}),
                         1)
        self.assertEqual(self.errors("x", "", top,
                                     ".github/configs/none.json"), 1)

    def test_build_options(self):
        top = {"base": {"runs_on": "x", "extra_cflags": "-DX"},
               "configs": [{"name": "a"}]}
        self.assertEqual(self.errors("x", "--threads 1 --private-dir=certs",
                                     top), 0)
        self.assertEqual(self.errors("x", "--extra-cflags='-DX -DY'", top), 1)
        self.assertEqual(self.errors("x", "--cc= --ldflags -lm", top), 2)
        # A list that is not under .github/configs is not checked.
        self.assertEqual(self.errors("y", "--cflags=-DX", top,
                                     '"$RUNNER_TEMP/c.json"'), 0)


class CheckDedup(unittest.TestCase):
    def errors(self, *jobs: tuple) -> int:
        # Each job is (runs-on, options); the config files are on x and y.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".github/configs").mkdir(parents=True)
            for runner in "xy":
                top = {"base": {"runs_on": runner}, "configs": [{"name": "a"}]}
                (root / f".github/configs/{runner}.json").write_text(
                    json.dumps(top))
            doc = {"jobs": {
                f"j{i}": {"runs-on": runs_on, "steps": [{"run": (
                    ".github/scripts/find-duplicate-configs.py \\\n"
                    f"  {opts} .github/configs/*.json")}]}
                for i, (runs_on, opts) in enumerate(jobs)}}
            with contextlib.redirect_stdout(io.StringIO()):
                return cw.check_dedup(pathlib.Path("t.yml"), doc, root)

    def test_runners(self):
        self.assertEqual(self.errors(("x", "--runs-on x"),
                                     ("y", "--runs-on=y")), 0)
        self.assertEqual(self.errors(("x", "--runs-on x")), 1)
        self.assertEqual(self.errors(("x", "--runs-on x"),
                                     ("x", "--runs-on y")), 1)
        # Without --runs-on, one job takes every file.
        self.assertEqual(self.errors(("x", "-o out")), 0)


class CheckRunners(unittest.TestCase):
    def errors(self, pairs: list, called: set = frozenset()) -> int:
        with mock.patch.object(deps, "bundle_images", dict):
            checker = deps.Checker({}, stream=io.StringIO())
        checker.check_runners("w", "j", pairs, set(called))
        return checker.errors

    def test_runner_matches_tag(self):
        full = "ubuntu-24.04-full"
        self.assertEqual(self.errors([("ubuntu-24.04", full)]), 0)
        self.assertEqual(self.errors([("ubuntu-24.04", full),
                                      ("ubuntu-22.04", full)]), 1)
        self.assertEqual(self.errors([("ubuntu-22.04", full)],
                                     {("ubuntu-22.04", full)}), 0)
        self.assertEqual(self.errors([("ubuntu-latest", full)]), 1)


class ConfigFile(unittest.TestCase):
    def load(self, top: object) -> list:
        def error(msg: str):
            raise ValueError(msg)

        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "c.json"
            path.write_text(json.dumps(top))
            opts = argparse.Namespace(json=str(path), cc=None, cflags="",
                                      extra_cflags="", ldflags="")
            return pmc.load_configs(opts, error)

    def test_runs_on(self):
        got = self.load({"base": {"runs_on": "x", "extra_cflags": "-DX"},
                         "configs": [{"name": "a"}]})
        self.assertEqual([(c.name, c.extra_cflags) for c in got],
                         [("a", "-DX")])
        for top in ({"configs": [{"name": "a", "runs_on": "x"}]},
                    {"base": {"runs_on": 1}, "configs": [{"name": "a"}]}):
            with self.subTest(top=top), \
                    self.assertRaisesRegex(ValueError, "runs_on"):
                self.load(top)


class Deadline(unittest.TestCase):
    @contextlib.contextmanager
    def tree(self, configs: list, autogen: str = "", configure: str = ""):
        # Yields a fake source tree and the runner's command line for it.
        with tempfile.TemporaryDirectory() as tmp:
            scripts = pathlib.Path(tmp) / ".github/scripts"
            scripts.mkdir(parents=True)
            shutil.copy(SCRIPTS / "parallel-make-check.py", scripts)
            for name, body in (("autogen.sh", autogen),
                               ("configure", configure)):
                if body:
                    script = pathlib.Path(tmp) / name
                    script.write_text(f"#!/bin/sh\n{body}\n")
                    script.chmod(0o755)
            cfg = pathlib.Path(tmp) / "cfg.json"
            cfg.write_text(json.dumps(configs))
            yield pathlib.Path(tmp), [
                sys.executable, str(scripts / "parallel-make-check.py"),
                "--threads", "2", "--timeout", "5", str(cfg)]

    def run_pmc(self, configs: list, *opts: str, autogen: str = "",
                configure: str = "") -> tuple[int, dict]:
        with self.tree(configs, autogen, configure) as (_, argv):
            out = subprocess.run(argv[:-1] + list(opts) + argv[-1:],
                                 capture_output=True, text=True, timeout=120,
                                 env={"PATH": "/usr/bin:/bin"})
        self.stdout = out.stdout
        return out.returncode, dict(re.findall(
            r"^\| (\w+) \| (.+?) \| [\d.]+ \|$", out.stdout, re.M))

    def config(self, name: str, minutes: float, *cmd: str) -> dict:
        return {"name": name, "minutes": minutes, "build": False,
                "run": [list(cmd)]}

    def test_every_config_cut_off_is_labelled(self):
        configs = [self.config("a", 3, "sleep", "600"),
                   self.config("b", 2, "sleep", "600"),
                   self.config("c", 1, "sleep", "1")]
        for mode in ("--fail-fast", "--no-fail-fast"):
            with self.subTest(mode=mode):
                rc, got = self.run_pmc(configs, mode, "--deadline", "0.05")
                self.assertEqual(rc, 1)
                self.assertIn("run deadline in sleep 600", got["a"])
                self.assertIn("run deadline in sleep 600", got["b"])
                self.assertIn("run deadline before", got["c"])

    def test_real_failure_is_not_a_deadline(self):
        configs = [self.config("bad", 3, "bash", "-c", "sleep 1; exit 1"),
                   self.config("b", 2, "sleep", "600"),
                   self.config("c", 1, "sleep", "1")]
        rc, got = self.run_pmc(configs, "--fail-fast", "--deadline", "0.05")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL (bash -c sleep 1; exit 1)", got["bad"])
        self.assertIn("aborted", got["b"])
        self.assertIn("aborted", got["c"])

    def test_failure_seen_after_deadline(self):
        # A step that fails before the deadline but is seen after it keeps
        # its own label.
        step = "kill -STOP $PPID; (sleep 5; kill -CONT $PPID) & exit 9"
        rc, got = self.run_pmc([self.config("a", 1, "sh", "-c", step)],
                               "--deadline", "0.05")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL (sh -c", got["a"])

    def test_timeout_across_deadline_is_not_aborted(self):
        # b's --timeout kill is still in its grace when c hits the deadline.
        slow = "trap 'sleep 3; exit 9' TERM; sleep 600 & wait"
        configs = [self.config("b", 3, "sh", "-c", slow),
                   self.config("a", 2, "sleep", "2"),
                   self.config("c", 1, "sleep", "600")]
        rc, got = self.run_pmc(configs, "--fail-fast", "--timeout", "0.08",
                               "--deadline", "0.1")
        self.assertEqual(rc, 1)
        self.assertIn("timeout in sh -c", got["b"])
        self.assertIn("run deadline in sleep 600", got["c"])

    def test_timeout_dumps_step_log(self):
        rc, got = self.run_pmc([{"name": "a", "minutes": 1}],
                               "--timeout", "0.05", "--deadline", "1",
                               configure="echo marker >config.log; sleep 600")
        self.assertEqual(rc, 1)
        self.assertIn("timeout in configure", got["a"])
        self.assertIn("==== a: config.log ====\nmarker", self.stdout)

    def test_autogen_is_bounded(self):
        configs = [{"name": "a", "minutes": 1}]
        rc, _ = self.run_pmc(configs, "--deadline", "0.05",
                             autogen="sleep 600")
        self.assertEqual(rc, 1)
        self.assertIn("autogen.sh hit --deadline", self.stdout)

    def test_interrupt_stops_autogen(self):
        autogen = "echo $$ >pid.tmp; mv pid.tmp autogen.pid; exec sleep 600"
        with self.tree([{"name": "a", "minutes": 1}], autogen) as (tmp, argv):
            runner = subprocess.Popen(
                argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin"},
                preexec_fn=lambda: signal.signal(signal.SIGINT,
                                                 signal.SIG_DFL))
            try:
                pid_file = tmp / "autogen.pid"
                end = time.monotonic() + 60
                while not pid_file.exists() and time.monotonic() < end:
                    time.sleep(0.1)
                self.assertTrue(pid_file.exists(), "autogen.sh never ran")
                runner.send_signal(signal.SIGINT)
                runner.wait(timeout=60)
            finally:
                if runner.poll() is None:
                    runner.kill()
                    runner.wait()
            pid = int(pid_file.read_text())
        end = time.monotonic() + 10
        while time.monotonic() < end:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.1)
        os.kill(pid, signal.SIGKILL)
        self.fail("autogen.sh outlived an interrupted runner")

    def test_configure_only_skips_make(self):
        # No Makefile, so a make step would fail.
        configs = [{"name": "a", "minutes": 1}]
        rc, got = self.run_pmc(configs, "--configure-only",
                               configure="echo ok >config.log")
        self.assertEqual(rc, 0)
        self.assertIn("pass", got["a"])
        rc, got = self.run_pmc(configs, configure="echo ok >config.log")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL (make)", got["a"])


# Fake configure, since the real one needs autogen and takes minutes.
FAKE_CONFIGURE = r"""
case "$*" in *--fail*) echo "configure: error: in \`$PWD':"
  echo "configure: error: bad option"; exit 1 ;; esac
case "$*" in *--enable-c*) opt=C ;; *) opt=A ;; esac
case "$*" in *--enable-d*) more=-DD ;; *) more= ;; esac
mkdir -p wolfssl
printf 'S["WOLFSSL_CONFIG_ARGS"]=" "\\\n"%s"\n' "$*" >config.status
printf 'S["WOLFSSL_BUILD_DATE"]="%s"\n' "$$" >>config.status
printf 'S["AM_CFLAGS"]="-DOPT"\\\n" %s"\n' "$more" >>config.status
printf 'S["OPT"]="%s"\n' "$opt" >>config.status
echo "#define $opt" >wolfssl/options.h
case "$*" in *--late*) echo "configure: error: late"; exit 1 ;; esac
"""


class FindDuplicates(unittest.TestCase):
    def find(self, *files: object, rc: int = 0, args: tuple = (),
             sources: dict = {}) -> dict:
        # A bare list is the configs of a file on runner x.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            scripts = root / ".github/scripts"
            scripts.mkdir(parents=True)
            for name in ("parallel-make-check.py",
                         "find-duplicate-configs.py"):
                shutil.copy(SCRIPTS / name, scripts)
            configure = root / "configure"
            configure.write_text(f"#!/bin/sh\n{FAKE_CONFIGURE}")
            configure.chmod(0o755)
            for name, text in {"configure.ac": "AC_INIT\n",
                               **sources}.items():
                (root / name).parent.mkdir(exist_ok=True)
                (root / name).write_text(text)
            for cmd in (["init", "-q"], ["add", "."]):
                subprocess.run(["git", "-C", tmp, *cmd], check=True)
            paths = []
            for i, top in enumerate(files):
                if isinstance(top, list):
                    top = {"base": {"runs_on": "x"}, "configs": top}
                paths.append(root / f"list{i}.json")
                paths[-1].write_text(json.dumps(top))
            out = subprocess.run(
                [sys.executable, str(scripts / "find-duplicate-configs.py"),
                 "-o", str(root / "out"), "--threads", "2", *args] +
                [str(p) for p in paths],
                capture_output=True, text=True, timeout=120,
                env={"PATH": "/usr/bin:/bin"})
            self.assertEqual(out.returncode, rc, out.stdout + out.stderr)
            self.stderr = out.stderr
            if rc:
                return {}
            self.assertEqual(sorted(root.glob("build-*")), [])
            data = json.loads(
                (root / "out/duplicate-configs.json").read_text())
            self.logs = sorted(p.name for p in (root / "out/logs").iterdir())
            self.report = (root / "out/report.md").read_text()
        self.data = data
        return {row["name"]: row for row in data["configs"]}

    def test_groups(self):
        got = self.find(
            [{"name": "a", "configure": ["--enable-a"]},
             {"name": "c", "configure": ["--enable-c"]}],
            [{"name": "b", "configure": ["--enable-b"]},
             {"name": "d", "configure": ["--enable-d"]},
             {"name": "a-make", "configure": ["--enable-a"],
              "extra_cflags": "-DX"},
             {"name": "bad", "configure": ["--fail"]}])
        self.assertEqual(got["a"]["status"], "covering")
        self.assertEqual(got["b"]["status"], "skip")
        self.assertEqual(got["a"]["fingerprint"], got["b"]["fingerprint"])
        self.assertEqual(got["c"]["status"], "unique")
        self.assertEqual(got["d"]["status"], "unique")
        self.assertEqual(got["a-make"]["status"], "unique")
        self.assertEqual(got["bad"]["status"], "failed")
        self.assertEqual(got["bad"]["error"], "bad option")
        self.assertEqual(self.data["version"], 1)
        self.assertEqual(self.data["skips"],
                         [{"file": "list1.json", "name": "b",
                           "covered_by": {"file": "list0.json",
                                          "name": "a"}}])
        names = [[self.data["configs"][i]["name"] for i in g["configs"]]
                 for g in self.data["same_configure"]]
        self.assertEqual(names, [["a", "b", "a-make"]])
        self.assertIn('differs in extra_cflags `"-DX"` (first: `""`)',
                      self.report)

    def test_late_failure(self):
        # configure can fail after it writes config.status and options.h.
        got = self.find([{"name": "a"},
                         {"name": "late", "configure": ["--late"]}])
        self.assertEqual(got["a"]["status"], "unique")
        self.assertEqual(got["late"]["status"], "failed")
        self.assertEqual(got["late"]["error"], "late")
        self.assertEqual(self.logs, ["list0-late.log"])

    def test_base(self):
        # list1.json's "base" sets make flags and check, so its "b" is not
        # a's, and "b" sets nothing of its own.
        got = self.find([{"name": "a", "configure": ["--enable-a"]}],
                        {"base": {"runs_on": "x", "extra_cflags": "-DY",
                                  "check": False},
                         "configs": [{"name": "b",
                                      "configure": ["--enable-a"]}]})
        self.assertEqual(got["a"]["status"], "unique")
        self.assertEqual(got["b"]["status"], "unique")
        self.assertNotEqual(got["a"]["fingerprint"], got["b"]["fingerprint"])
        self.assertEqual(got["b"]["settings"], {})
        self.assertEqual([f["base"] for f in self.data["files"]],
                         [{}, {"extra_cflags": "-DY", "check": False}])

    def test_inputs(self):
        top = {"base": {"runs_on": "x"},
               "configs": [{"name": "a", "user_settings": "us.h",
                            "prepare": [["sh", "../set.sh", "X=1"]]},
                           {"name": "b"}]}
        sources = {"us.h": "#define X\n", "set.sh": "exit 0\n",
                   "m4/ax.m4": "AX\n"}
        # libtoolize's macros are ignored and depend on the host.
        self.find(top, sources={**sources, "m4/libtool.m4": "LT\n",
                                ".gitignore": "libtool.m4\n"})
        sha = {name: hashlib.sha256(text.encode()).hexdigest()
               for name, text in {"configure.ac": "AC_INIT\n",
                                  "list0.json": json.dumps(top),
                                  **sources}.items()}
        self.assertEqual(self.data["files"][0]["inputs"], sha)

    def test_failed_shard(self):
        configs = [{"name": n, "shards": 3,
                    "prepare": [["sh", "-c", "test $SHARD != 2"]]}
                   for n in "ab"]
        got = self.find(configs)
        self.assertEqual({n: row["status"] for n, row in got.items()},
                         {"a": "failed", "b": "failed"})
        self.assertEqual(self.logs, ["list0-a-2.log", "list0-b-2.log"])

    def test_runner_error(self):
        # a's shard names collide with a-1, so the runner starts nothing.
        self.find([{"name": "a", "shards": 2}, {"name": "a-1"}], rc=1)
        self.assertIn("exited 2 without results", self.stderr)

    def test_runner_groups(self):
        # Same config everywhere; only the two on runner x are grouped.
        files = [{"base": {"runs_on": runner},
                  "configs": [{"name": n, "configure": ["--enable-a"]}]}
                 for n, runner in zip("abc", "xyx")]
        got = self.find(*files)
        self.assertEqual({n: got[n]["status"] for n in "abc"},
                         {"a": "covering", "b": "unique", "c": "skip"})
        self.assertEqual([f["runs_on"] for f in self.data["files"]],
                         ["x", "y", "x"])
        got = self.find(*files, args=("--runs-on", "x"))
        self.assertEqual({n: row["status"] for n, row in got.items()},
                         {"a": "covering", "c": "skip"})
        self.assertEqual([f["file"] for f in self.data["files"]],
                         ["list0.json", "list2.json"])
        self.find(*files, rc=1, args=("--runs-on", "z"))
        self.assertIn('no file has "runs_on": "z"', self.stderr)

    def test_runner_required(self):
        self.find({"configs": [{"name": "a"}]}, rc=1)
        self.assertIn('no "runs_on"', self.stderr)


if __name__ == "__main__":
    unittest.main()
