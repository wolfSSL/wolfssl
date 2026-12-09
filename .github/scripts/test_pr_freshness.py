#!/usr/bin/env python3
# Tests for pr-freshness.sh against a local git remote and a fake gh.
#
#   python3 -m unittest discover -s .github/scripts -p 'test_*.py'

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "pr-freshness.sh"

FAKE_GH = """#!/bin/sh
if [ "$1 $2" = "api graphql" ]; then
    printf '%s' "$FAKE_GH_PRS"
    exit 0
fi
echo "$*" >> "$FAKE_GH_LOG"
case "$*" in
    *"statuses/$FAKE_GH_FAIL_SHA "*) exit 1 ;;
esac
"""

GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
}


class PrFreshness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        root = pathlib.Path(cls.tmp)
        src = root / "src"
        src.mkdir()
        env = {**os.environ, **GIT_ENV}

        def git(*args, cwd=src):
            return subprocess.run(["git", *args], cwd=cwd, env=env, check=True,
                                  capture_output=True, text=True).stdout.strip()

        def commit(msg):
            git("commit", "-q", "--allow-empty", "-m", msg)
            return git("rev-parse", "HEAD")

        # master: m0 m1 m2 m3. PR 1 forks at m0 (3 behind), PR 2 at m1 (2 behind).
        git("init", "-q", "-b", "master")
        commit("m0")
        git("checkout", "-q", "-b", "old")
        cls.old = commit("old pr")
        git("checkout", "-q", "master")
        commit("m1")
        git("checkout", "-q", "-b", "new")
        cls.new = commit("new pr")
        git("checkout", "-q", "master")
        commit("m2")
        commit("m3")

        origin = root / "origin.git"
        git("init", "-q", "--bare", "-b", "master", str(origin), cwd=root)
        git("config", "uploadpack.allowFilter", "true", cwd=origin)
        git("push", "-q", str(origin), "master",
            "old:refs/pull/1/head", "new:refs/pull/2/head")
        cls.remote = origin.as_uri()

        cls.bin = root / "bin"
        cls.bin.mkdir()
        for name, body in (("gh", FAKE_GH), ("sleep", "#!/bin/sh\nexit 0\n")):
            path = cls.bin / name
            path.write_text(body)
            path.chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def sweep(self, prs, limit="3", fail_sha="", dry_run="0"):
        work = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        log = work / "gh.log"
        log.touch()
        env = {**os.environ, **GIT_ENV,
               "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
               "GITHUB_REPOSITORY": "example/repo",
               "PR_FRESHNESS_REMOTE": self.remote,
               "PR_BEHIND_LIMIT": limit,
               "DRY_RUN": dry_run,
               "RUNNER_TEMP": str(work),
               "FAKE_GH_PRS": "".join("\t".join(map(str, p)) + "\n" for p in prs),
               "FAKE_GH_LOG": str(log),
               "FAKE_GH_FAIL_SHA": fail_sha}
        env.pop("GITHUB_STEP_SUMMARY", None)
        proc = subprocess.run(["bash", str(SCRIPT)], env=env,
                              capture_output=True, text=True)
        posts = {}
        for line in log.read_text().splitlines():
            sha = line.split("/statuses/")[1].split()[0]
            posts[sha] = line.split("state=")[1].split()[0]
        return proc, posts

    def test_rejects_bad_limits(self):
        for limit in ("", "abc", "0", "00", "-1", "007", "1.5"):
            with self.subTest(limit=limit):
                proc, posts = self.sweep([(1, self.old, "", "none")], limit=limit)
                self.assertEqual(proc.returncode, 2, proc.stdout)
                self.assertEqual(posts, {})

    def test_fails_at_the_limit(self):
        proc, posts = self.sweep([(1, self.old, "", "none"),
                                  (2, self.new, "", "none")])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(posts, {self.old: "failure", self.new: "success"})

    def test_passes_one_below_the_limit(self):
        proc, posts = self.sweep([(1, self.old, "", "none")], limit="4")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(posts, {self.old: "success"})

    def test_unchanged_status_is_not_reposted(self):
        proc, posts = self.sweep([(1, self.old, self.old, "failure"),
                                  (2, self.new, self.new, "success")])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(posts, {})

    def test_status_on_an_older_head_is_ignored(self):
        proc, posts = self.sweep([(2, self.new, self.old, "success")])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(posts, {self.new: "success"})

    def test_head_moved_since_query_is_skipped(self):
        proc, posts = self.sweep([(1, self.new, "", "none")])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(posts, {})

    def test_dry_run_posts_nothing(self):
        proc, posts = self.sweep([(1, self.old, "", "none")], dry_run="1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(posts, {})
        self.assertIn("would set PR #1", proc.stdout)

    def test_failed_post_does_not_stop_the_sweep(self):
        proc, posts = self.sweep([(1, self.old, "", "none"),
                                  (2, self.new, "", "none")], fail_sha=self.old)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(posts[self.new], "success")


if __name__ == "__main__":
    unittest.main()
