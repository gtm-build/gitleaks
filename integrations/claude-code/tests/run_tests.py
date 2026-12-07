#!/usr/bin/env python3
"""Tests for the Gitleaks hook, in both its bash and PowerShell versions.

Every case runs the real hook, with real Gitleaks, against a real temporary git
repository. The fake key is built at run time and is never written into a source
file. A test that throws counts as a failure, and the number of tests that ran
must equal EXPECTED, so a test that silently stops running also fails the suite.

Usage:
  python tests/run_tests.py --gitleaks <path to gitleaks>
  python tests/run_tests.py --gitleaks <path> --only bash
  python tests/run_tests.py --gitleaks <path> --hook-dir <folder with a copy of the hooks>
  python tests/run_tests.py --gitleaks <path> --filter <text in the test name>
  python tests/run_tests.py --count-only

Needs Python 3.8 or later, git, jq and Gitleaks. Standard library only. Exit code
0 means every test passed and the count matched.
"""
import argparse
import json
import os
import random
import shutil
import stat
import string
import subprocess
import sys
import tempfile
import time

FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# One count per hook. Change these only when a test is added or removed on purpose.
EXPECTED = {"bash": 241, "powershell": 238}

DENY, PASS, WARN = "deny", "pass", "warn"


def fake_key():
    """A value shaped like a GitHub token, made fresh for each run."""
    alphabet = string.ascii_letters + string.digits
    return "gh" + "p_" + "".join(random.choice(alphabet) for _ in range(36))


KEY = fake_key()
KEY_LINE = 'token = "' + KEY + '"\n'

# ------------------------------------------------------------------ the cases
#
# (fixture, command, expected). The fixture is the repository the command runs in.
# {key} becomes the fake key at run time. These run through both hooks.

BASH_CASES = [
    # What the brief names first.
    ("staged", 'git commit -m "add config"', DENY),
    ("clean", 'git commit -m "add notes"', PASS),
    ("pushdirty", "git push", DENY),
    ("pushclean", "git push", PASS),
    # Forms of commit that must be seen.
    ("staged", "git add . && git commit -m x", DENY),
    ("staged", "cd sub && git commit -m x", DENY),
    ("staged", "git -C sub commit -m x", DENY),
    ("staged", "true && git commit -m x", DENY),
    ("staged", "true; git commit -m x", DENY),
    ("staged", "false || git commit -m x", DENY),
    ("staged", "echo a | git commit -F -", DENY),
    ("staged", "(git commit -m x)", DENY),
    ("staged", "{ git commit -m x; }", DENY),
    ("staged", "if true; then git commit -m x; fi", DENY),
    ("staged", "for i in 1; do git commit -m x; done", DENY),
    ("staged", "X=1 git commit -m x", DENY),
    ("staged", "env X=1 git commit -m x", DENY),
    ("staged", "timeout 30 git commit -m x", DENY),
    ("staged", "command git commit -m x", DENY),
    ("staged", "nohup git commit -m x", DENY),
    ("staged", "/usr/bin/git commit -m x", DENY),
    ("staged", "git.exe commit -m x", DENY),
    ('staged', '"git" commit -m x', DENY),
    ("staged", "git   commit    -m x", DENY),
    ("staged", "git --no-pager commit -m x", DENY),
    ("staged", "git -c user.name=x commit -m x", DENY),
    ("staged", "git commit --no-verify -m x", DENY),
    ("staged", "git commit -nm x", DENY),
    ("staged", "git commit --amend --no-edit", DENY),
    ("staged", 'bash -c "git commit -m x"', DENY),
    ("staged", "sh -c 'git commit -m x'", DENY),
    ("staged", 'bash -lc "git commit -m x"', DENY),
    ("staged", 'eval "git commit -m x"', DENY),
    ("staged", 'echo "$(git commit -m x)"', DENY),
    ("staged", "echo $(git commit -m x)", DENY),
    ("staged", "echo `git commit -m x`", DENY),
    ("staged", "git commit -m x 2>&1", DENY),
    ("staged", "git commit -m x > out.txt", DENY),
    ("staged", "git commit -m x &", DENY),
    ("staged", "git commit -m x\ngit status", DENY),
    ("staged", "git status\ngit commit -m x", DENY),
    ("staged", "git commit \\\n  -m x", DENY),
    ("staged", "git commit -m \"$(cat <<'EOF'\nA message that says don't panic (really)\nEOF\n)\"", DENY),
    # Text that only mentions the commands. The key is staged, so a false trigger
    # would show up as a deny.
    ("staged", 'echo "git commit -m x"', PASS),
    ("staged", "echo 'git commit -m x'", PASS),
    ("staged", "echo git commit -m x", PASS),
    ("staged", 'printf "git push\\n"', PASS),
    ("staged", 'grep -r "git commit" .', PASS),
    ("staged", 'git log --grep "git commit"', PASS),
    ("staged", "git log --oneline -5 # git commit", PASS),
    ("staged", "# git commit -m x", PASS),
    ("staged", "cat <<'EOF'\ngit commit -m x\nEOF", PASS),
    ("staged", "cat <<EOF > notes.txt\ngit push\nEOF", PASS),
    ("staged", "cat <<-EOF\n\tgit commit -m x\n\tEOF", PASS),
    ("staged", "git status", PASS),
    ("staged", "git commit-tree HEAD^{tree}", PASS),
    ("staged", "git stash push -m commit", PASS),
    ("staged", "git remote -v && echo commit", PASS),
    ("staged", "mygit commit -m x", PASS),
    ("staged", "git-commit-helper push", PASS),
    ("staged", "python -c \"print('git commit')\"", PASS),
    ("staged", 'echo "a && git commit -m x"', PASS),
    ("staged", "echo 'a; git commit -m x'", PASS),
    ("staged", 'echo \\"git commit -m x\\"', PASS),
    ("staged", "echo git commit; echo done", PASS),
    ("staged", 'echo "`date` git commit"', PASS),
    ("staged", 'echo "$(date) git push"', PASS),
    ("staged", "npm run commit", PASS),
    ("staged", "ls commit push", PASS),
    ("staged", 'git log --format="%s git push"', PASS),
    ("staged", "git diff -- commit", PASS),
    ("staged", "git show push", PASS),
    ("staged", 'git add . && echo "git commit"', PASS),
    ("staged", "bash -c 'echo \"git commit -m x\"'", PASS),
    ("staged", "timeout 30 echo git commit", PASS),
    # What a commit takes from the working tree.
    ("untracked", "git commit -m x", PASS),
    ("untracked", "git add . && git commit -m x", DENY),
    ("untracked", "git add -A; git commit -m x", DENY),
    ("untracked", "git add k.txt && git commit -m x", DENY),
    ("untracked", "git stage . && git commit -m x", DENY),
    ("untracked", "git commit -am x", PASS),
    ("untracked", "git commit -a -m x", PASS),
    ("untracked", "git add .", PASS),
    ("unstaged", "git commit -m x", PASS),
    ("unstaged", "git commit -am x", DENY),
    ("unstaged", "git commit -a -m x", DENY),
    ("unstaged", "git commit --all -m x", DENY),
    ("unstaged", "git commit -m x t.txt", DENY),
    ("unstaged", "git commit -m x -- t.txt", DENY),
    ("unstaged", "git commit --only t.txt -m x", DENY),
    ("unstaged", "git commit -i t.txt -m x", DENY),
    ("unstaged", 'git commit -m "-a"', PASS),
    ("unstaged", "git commit --message=-a", PASS),
    ("unstaged", "git commit --message -a", PASS),
    ("unstaged", "git commit -F msg.txt", PASS),
    ("unstaged", "git commit $FLAGS", DENY),
    ("ignored", "git add . && git commit -m x", PASS),
    # The command text goes out too.
    ("clean", 'git commit -m "{key}"', DENY),
    ("pushclean", "git push https://user:{key}@example.com/repo.git main", DENY),
    ("clean", 'echo "{key}"', PASS),
    # What a push sends.
    ("pushdirty", "git push origin", DENY),
    ("pushdirty", "git push origin main", DENY),
    ("pushdirty", "git push -u origin main", DENY),
    ("pushdirty", "git push --set-upstream origin main", DENY),
    ("pushdirty", "git push origin HEAD", DENY),
    ("pushdirty", "git push origin HEAD:main", DENY),
    ("pushdirty", "git push origin +main", DENY),
    ("pushdirty", "git push --force origin main", DENY),
    ("pushdirty", "git push --all", DENY),
    ("pushdirty", "git push --all origin", DENY),
    ("pushdirty", "git push origin main:refs/heads/other", DENY),
    ("pushdirty", "git push origin $BRANCH", DENY),
    ("pushdirty", "git push origin no-such-branch", DENY),
    ("pushdirty", "git -C . push", DENY),
    ("pushdirty", "git commit --allow-empty -m x && git push", DENY),
    ("pushdirty", "git commit --allow-empty -m \"$(cat <<'EOF'\nit's done (ok)\nEOF\n)\" && git push", DENY),
    ("pushdirty", "git push origin clean", PASS),
    ("pushdirty", "git push origin clean:clean", PASS),
    ("pushdirty", "git push origin :old", PASS),
    ("pushdirty", "git push origin --delete old", PASS),
    ("pushdirty", "git push --delete origin old", PASS),
    ("pushdirty", "git push -d origin old", PASS),
    ("pushdirty", "git stash push", PASS),
    ("pushdirty", "git pull", PASS),
    ("pushclean", "git push origin main", PASS),
    ("removed", "git push", DENY),
    ("merge", "git push", DENY),
    ("pushmsg", "git push", DENY),
    ("onorigin", "git push", PASS),
    ("onorigin", "git push origin main", PASS),
    ("onorigin", "git push backup main", DENY),
    ("firstpush", "git push -u origin main", DENY),
    ("firstpush", "git push", DENY),
    ("unborn", "git push", PASS),
    ("unborn", "git commit -m x", DENY),
    # Which repository the command works in.
    ("norepo", "git commit -m x", WARN),
    ("norepo", "git init && git add . && git commit -m x", WARN),
    ("staged", "cd $SOMEWHERE && git commit -m x", WARN),
    ("staged", "git --git-dir=.git commit -m x", WARN),
    ("outer", "cd repo && git commit -m x", DENY),
    ("outer", 'cd "repo/sub dir" && git commit -m x', DENY),
    ("outer", "cd repo && cd sub && git commit -m x", DENY),
    ("outer", "(cd repo && git commit -m x); git status", DENY),
    ("outer", "(cd repo) && git commit -m x", WARN),
    ("outer", "git -C repo commit -m x", DENY),
    ("outer", 'git -C "repo/sub dir" commit -m x', DENY),
    # Gitleaks' own settings in the repository are respected.
    ("allowcomment", "git commit -m x", PASS),
    ("ignorefile", "git commit -m x", PASS),
    # Line ending warnings from git are not a failed scan.
    ("crlf", "git add . && git commit -m x", PASS),
    # A linked worktree keeps its index in one place and its objects in another.
    ("worktree", "git add . && git commit -m x", DENY),
    ("worktree", "git commit -m x", PASS),
    # Stated limits. Each line backs a sentence in the README, so a change in
    # behaviour shows up here as a red test and the README gets corrected.
    ("ignored", "git add -f k.txt && git commit -m x", PASS),
    ("untracked", "git add README.txt && git commit -m x", DENY),
    ("staged", "sudo -u someone git commit -m x", PASS),
    ("aliased", "git ci -m x", PASS),
    ("staged", "./commit-and-push.sh", PASS),
    ("staged", "gh pr create --fill", PASS),
    ("staged", "git merge --no-edit side", PASS),
    ("staged", "powershell -EncodedCommand ZwBpAHQA", PASS),
    ("clean", 'echo "$TOKEN" > k.txt && git add k.txt && git commit -m x', PASS),
    ("pushconfig", "git push", PASS),
]

POWERSHELL_CASES = [
    ("staged", 'git commit -m "x"', DENY),
    ("staged", "git commit -m 'x'", DENY),
    ("staged", "Set-Location sub; git commit -m x", DENY),
    ("staged", "Set-Location -Path sub; git commit -m x", DENY),
    ("staged", "set-location sub; git commit -m x", DENY),
    ("staged", "Push-Location sub; git commit -m x", DENY),
    ("staged", "& git commit -m x", DENY),
    ("staged", "if ($true) { git commit -m x }", DENY),
    ("staged", "if ($true) {git commit -m x}", DENY),
    ("staged", "foreach ($i in 1) { git commit -m x }", DENY),
    ("staged", '"$(git commit -m x)"', DENY),
    ("staged", 'Invoke-Expression "git commit -m x"', DENY),
    ("staged", "iex 'git commit -m x'", DENY),
    ("staged", 'powershell -NoProfile -Command "git commit -m x"', DENY),
    ("staged", "cmd /c git commit -m x", DENY),
    ("staged", 'git commit -m "a`"b"', DENY),
    ("staged", "git commit -m @'\nmessage says git push\n'@", DENY),
    ("staged", "git add .; git commit -m x", DENY),
    ("staged", "Write-Output C:\\dir\\; git commit -m x", DENY),
    ("unstaged", "git commit -am x", DENY),
    ("pushdirty", "git push", DENY),
    ("pushdirty", "git commit --allow-empty -m @'\nthis says git push\n'@", PASS),
    ("pushdirty", "git push origin clean", PASS),
    ("staged", 'Write-Output "git commit -m x"', PASS),
    ("staged", "Write-Host 'git push'", PASS),
    ("staged", "@'\ngit commit -m x\n'@ | Out-File notes.txt", PASS),
    ("staged", "@'\ndon't\ngit commit -m x\n'@ | Out-File notes.txt", PASS),
    ("staged", '@"\ngit commit -m x\n"@ | Out-File notes.txt', PASS),
    ("staged", "# git commit -m x", PASS),
    ("staged", 'Get-Content log.txt | Select-String "git commit"', PASS),
    ("staged", 'git log --grep "git commit"', PASS),
    ("staged", 'Write-Output "a; git commit -m x"', PASS),
    ("staged", 'Write-Output `"git commit -m x`"', PASS),
]

GARBAGE = [
    ("empty input", b""),
    ("plain text", b"this is not json"),
    ("half an object", b'{"tool_name":"Bash"'),
    ("a JSON array", b"[]"),
    ("a JSON number", b"123"),
    ("random bytes", bytes(range(1, 256))),
]

ODD_OBJECTS = [
    ("an empty object", {}),
    ("no tool input", {"tool_name": "Bash"}),
    ("a number as command", {"tool_name": "Bash", "tool_input": {"command": 123}}),
    ("a string as tool input", {"tool_name": "Bash", "tool_input": "git commit"}),
    ("a null command", {"tool_name": "Bash", "tool_input": {"command": None}}),
    ("another tool", {"tool_name": "Write", "tool_input": {"command": "git commit -m x"}}),
]

ODD_COMMANDS = [
    ("an open double quote", 'git commit -m "oops'),
    ("an open single quote", "git commit -m 'oops"),
    ("an open substitution", "echo $(git status"),
    ("a heredoc with no end", "git status <<EOF\nno end marker"),
    ("a lone backslash", "git commit -m x \\"),
]


# ------------------------------------------------------------------ helpers


def clean_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITLEAKS_", "GIT_"))}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = "Test User"
    env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    return env


def run(args, cwd=None, env=None):
    p = subprocess.run(args, cwd=cwd, env=env or clean_env(), stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise RuntimeError("fixture command failed: " + " ".join(args) + " :: " + p.stderr.decode("utf-8", "replace"))
    return p.stdout.decode("utf-8", "replace")


def remove_tree(path):
    # Git makes its object files read-only, and on Windows that stops a delete.
    for folder, _, names in os.walk(path):
        for name in names:
            os.chmod(os.path.join(folder, name), stat.S_IREAD | stat.S_IWRITE)
    shutil.rmtree(path, ignore_errors=True)


def write(path, text, binary=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(text if binary else text.encode("utf-8"))


class LazyPaths(dict):
    """Builds a fixture the first time a test asks for it."""

    def __init__(self, repos):
        super().__init__()
        self.repos = repos

    def __missing__(self, name):
        self[name] = getattr(self.repos, "build_" + name)()
        return self[name]


class Repos:
    """Each fixture is built once and shared. The hooks must not change them."""

    def __init__(self, root):
        self.root = root
        self.global_config = os.path.join(root, "empty-gitconfig")
        write(self.global_config, "")
        self.env = clean_env()
        self.env["GIT_CONFIG_GLOBAL"] = self.global_config
        self.paths = LazyPaths(self)

    def git(self, repo, *args):
        return run(["git", "-C", repo] + list(args), env=self.env)

    def new(self, name, first_commit=True):
        d = os.path.join(self.root, name)
        os.makedirs(d)
        run(["git", "init", "-q", "-b", "main", d], env=self.env)
        self.git(d, "config", "core.autocrlf", "false")
        if first_commit:
            write(os.path.join(d, "README.txt"), "hello\n")
            write(os.path.join(d, "sub", "keep.txt"), "keep\n")
            write(os.path.join(d, "sub dir", "keep.txt"), "keep\n")
            self.git(d, "add", ".")
            self.git(d, "commit", "-q", "-m", "first")
        return d

    def with_remote(self, d, name="origin"):
        bare = d + "-" + name + ".git"
        run(["git", "init", "-q", "--bare", bare], env=self.env)
        self.git(d, "remote", "add", name, bare)
        return bare

    def build_staged(self):
        d = self.new("staged")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        self.git(d, "add", "k.txt")
        return d

    def build_clean(self):
        d = self.new("clean")
        write(os.path.join(d, "notes.txt"), "just some notes\n")
        self.git(d, "add", "notes.txt")
        return d

    def build_untracked(self):
        d = self.new("untracked")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        return d

    def build_unstaged(self):
        d = self.new("unstaged")
        write(os.path.join(d, "t.txt"), "plain\n")
        self.git(d, "add", "t.txt")
        self.git(d, "commit", "-q", "-m", "add t")
        write(os.path.join(d, "t.txt"), KEY_LINE)
        return d

    def build_ignored(self):
        d = self.new("ignored")
        write(os.path.join(d, ".gitignore"), "k.txt\n")
        self.git(d, "add", ".gitignore")
        self.git(d, "commit", "-q", "-m", "ignore")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        return d

    def build_pushdirty(self):
        d = self.new("pushdirty")
        self.with_remote(d)
        self.git(d, "branch", "old")
        self.git(d, "push", "-q", "origin", "main", "old")
        self.git(d, "checkout", "-q", "-b", "clean")
        write(os.path.join(d, "c.txt"), "clean change\n")
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "clean change")
        self.git(d, "checkout", "-q", "main")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "add config")
        return d

    def build_pushclean(self):
        d = self.new("pushclean")
        self.with_remote(d)
        self.git(d, "push", "-q", "origin", "main")
        write(os.path.join(d, "c.txt"), "clean change\n")
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "clean change")
        return d

    def build_removed(self):
        d = self.new("removed")
        self.with_remote(d)
        self.git(d, "push", "-q", "origin", "main")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "add")
        self.git(d, "rm", "-q", "k.txt")
        self.git(d, "commit", "-q", "-m", "remove")
        return d

    def build_merge(self):
        # The key enters only in the merge commit itself.
        d = self.new("merge")
        self.with_remote(d)
        self.git(d, "push", "-q", "origin", "main")
        self.git(d, "checkout", "-q", "-b", "side")
        write(os.path.join(d, "s.txt"), "side\n")
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "side")
        self.git(d, "checkout", "-q", "main")
        write(os.path.join(d, "m.txt"), "main\n")
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "main")
        self.git(d, "merge", "-q", "--no-commit", "--no-ff", "side")
        write(os.path.join(d, "evil.txt"), KEY_LINE)
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "merge")
        return d

    def build_pushmsg(self):
        d = self.new("pushmsg")
        self.with_remote(d)
        self.git(d, "push", "-q", "origin", "main")
        self.git(d, "commit", "-q", "--allow-empty", "-m", "note " + KEY)
        return d

    def build_onorigin(self):
        # The key is already on origin but not on backup.
        d = self.new("onorigin")
        self.with_remote(d)
        self.with_remote(d, "backup")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "add")
        self.git(d, "push", "-q", "origin", "main")
        write(os.path.join(d, "c.txt"), "clean change\n")
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "clean change")
        return d

    def build_firstpush(self):
        d = self.new("firstpush")
        self.with_remote(d)
        write(os.path.join(d, "k.txt"), KEY_LINE)
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "add")
        write(os.path.join(d, "c.txt"), "later\n")
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "later")
        return d

    def build_unborn(self):
        d = self.new("unborn", first_commit=False)
        write(os.path.join(d, "k.txt"), KEY_LINE)
        self.git(d, "add", "k.txt")
        return d

    def build_norepo(self):
        d = os.path.join(self.root, "norepo")
        os.makedirs(d)
        return d

    def build_outer(self):
        # A plain folder that holds a repository with a key staged.
        d = os.path.join(self.root, "outer")
        os.makedirs(d)
        inner = os.path.join(d, "repo")
        os.makedirs(inner)
        run(["git", "init", "-q", "-b", "main", inner], env=self.env)
        write(os.path.join(inner, "sub", "keep.txt"), "keep\n")
        write(os.path.join(inner, "sub dir", "keep.txt"), "keep\n")
        self.git(inner, "add", ".")
        self.git(inner, "commit", "-q", "-m", "first")
        write(os.path.join(inner, "k.txt"), KEY_LINE)
        self.git(inner, "add", "k.txt")
        return d

    def build_allowcomment(self):
        d = self.new("allowcomment")
        write(os.path.join(d, "k.txt"), 'token = "' + KEY + '"  # gitleaks:allow\n')
        self.git(d, "add", "k.txt")
        return d

    def build_ignorefile(self):
        d = self.new("ignorefile")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        write(os.path.join(d, ".gitleaksignore"), "k.txt:github-pat:1\n")
        self.git(d, "add", "k.txt")
        return d

    def build_crlf(self):
        d = self.new("crlf")
        self.git(d, "config", "core.autocrlf", "true")
        write(os.path.join(d, "lf.txt"), b"one\ntwo\n", binary=True)
        return d

    def build_corrupt(self):
        # Gitleaks exits 0 here with no findings. Only its stderr shows the failure.
        d = self.new("corrupt")
        write(os.path.join(d, ".git", "index"), b"garbage", binary=True)
        return d

    def build_unicode(self):
        d = self.new("unicode")
        self.unicode_dir = "caf" + chr(233)
        write(os.path.join(d, self.unicode_dir, "keep.txt"), "keep\n")
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "folder")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        self.git(d, "add", "k.txt")
        return d

    def build_worktree(self):
        d = self.new("worktree-main")
        linked = os.path.join(self.root, "worktree-linked")
        self.git(d, "worktree", "add", "-q", "-b", "side", linked)
        write(os.path.join(linked, "k.txt"), KEY_LINE)
        return linked

    def build_aliased(self):
        d = self.new("aliased")
        self.git(d, "config", "alias.ci", "commit")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        self.git(d, "add", "k.txt")
        return d

    def build_pushconfig(self):
        # `git push` here sends main, because git config says so. The hook assumes
        # the current branch, which is clean, so it does not see the key on main.
        d = self.new("pushconfig")
        self.with_remote(d)
        self.git(d, "push", "-q", "origin", "main")
        write(os.path.join(d, "k.txt"), KEY_LINE)
        self.git(d, "add", ".")
        self.git(d, "commit", "-q", "-m", "add")
        self.git(d, "checkout", "-q", "-b", "work", "origin/main")
        self.git(d, "config", "remote.origin.push", "refs/heads/main:refs/heads/main")
        return d

    def build_binary(self):
        d = self.new("binary")
        write(os.path.join(d, "b.bin"), b"\x00\x01\x02" + KEY_LINE.encode(), binary=True)
        self.git(d, "add", "b.bin")
        return d


class Result:
    def __init__(self, code, out, err):
        self.code, self.out, self.err = code, out, err
        text = out.decode("utf-8", "replace").strip()
        self.decision = PASS
        self.reason = ""
        self.body = None
        if text:
            self.body = json.loads(text)  # one JSON object, or this throws
            if not isinstance(self.body, dict):
                raise AssertionError("stdout is not a JSON object")
            specific = self.body.get("hookSpecificOutput") or {}
            if specific.get("permissionDecision") == "deny":
                self.decision = DENY
                self.reason = specific.get("permissionDecisionReason", "")
            elif "systemMessage" in self.body:
                self.decision = WARN
                self.reason = self.body["systemMessage"]
            else:
                raise AssertionError("JSON with neither a deny nor a warning")


class Hook:
    def __init__(self, name, argv, strict_flag, repos, gitleaks):
        self.name, self.argv, self.strict_flag = name, argv, strict_flag
        self.repos, self.gitleaks = repos, gitleaks

    def env(self, extra=None, drop=()):
        env = dict(self.repos.env)
        env["GITLEAKS_HOOK_BIN"] = self.gitleaks
        for key, value in (extra or {}).items():
            env[key] = value
        for key in drop:
            env.pop(key, None)
        return env

    def call(self, data, env=None, flags=()):
        p = subprocess.run(self.argv + list(flags), input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env or self.env(), timeout=180)
        result = Result(p.returncode, p.stdout, p.stderr)
        if p.returncode != 0:
            raise AssertionError("exit code %d, stderr: %r" % (p.returncode, p.stderr[:200]))
        if KEY.encode() in p.stdout or KEY.encode() in p.stderr:
            raise AssertionError("THE KEY WAS PRINTED")
        if p.stderr.strip():
            raise AssertionError("unexpected stderr: %r" % p.stderr[:200])
        return result

    def ask(self, command, cwd, tool="Bash", env=None, flags=()):
        payload = {
            "session_id": "test",
            "cwd": cwd,
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": {"command": command.replace("{key}", KEY), "description": "test"},
            "tool_use_id": "toolu_test",
        }
        # ensure_ascii=False sends raw UTF-8. The default would escape non-ASCII text,
        # and a hook that misreads UTF-8 would then pass the test without being tested.
        return self.call(json.dumps(payload, ensure_ascii=False).encode("utf-8"), env=env, flags=flags)


def expect(result, wanted):
    if result.decision != wanted:
        raise AssertionError("expected %s, got %s: %s" % (wanted, result.decision, result.reason[:160]))


def assert_true(value, message):
    if not value:
        raise AssertionError(message)


# ------------------------------------------------------------------ named tests
#
# Each takes the hook. They run through both versions unless BASH_ONLY names them.


def t_deny_output_is_the_documented_json(h):
    r = h.ask("git commit -m x", h.repos.paths["staged"])
    expect(r, DENY)
    specific = r.body["hookSpecificOutput"]
    assert_true(specific["hookEventName"] == "PreToolUse", "hookEventName")
    assert_true(specific["permissionDecision"] == "deny", "permissionDecision")
    assert_true(list(r.body.keys()) == ["hookSpecificOutput"], "extra top-level keys: %s" % list(r.body.keys()))


def t_reason_names_the_rule_and_the_file(h):
    r = h.ask("git commit -m x", h.repos.paths["staged"])
    expect(r, DENY)
    assert_true("github-pat" in r.reason, "rule id missing: " + r.reason)
    assert_true("k.txt:1" in r.reason, "file and line missing: " + r.reason)
    assert_true("REDACTED" not in r.reason, "the hook should not quote a value at all")


def t_reason_names_a_commit_on_push(h):
    r = h.ask("git push", h.repos.paths["pushdirty"])
    expect(r, DENY)
    assert_true("(commit " in r.reason, "commit missing: " + r.reason)


def t_a_key_in_the_command_is_named_as_the_command_text(h):
    r = h.ask('git commit -m "{key}"', h.repos.paths["clean"])
    expect(r, DENY)
    assert_true("the command text" in r.reason, r.reason)


def t_a_key_in_a_message_is_named_as_a_commit_message(h):
    r = h.ask("git push", h.repos.paths["pushmsg"])
    expect(r, DENY)
    assert_true("a commit message" in r.reason, r.reason)


def logging_gitleaks(h):
    """A stand-in that records the real arguments of each call, then runs Gitleaks."""
    folder = tempfile.mkdtemp(dir=h.repos.root)
    log = os.path.join(folder, "calls.log")
    if os.name == "nt" and h.name == "powershell":
        shim = os.path.join(folder, "gitleaks-shim.cmd")
        write(shim, '@echo %* >> "' + log + '"\r\n@"' + h.gitleaks + '" %*\r\n')
    else:
        shim = os.path.join(folder, "gitleaks-shim")
        target = h.gitleaks.replace("\\", "/")
        write(shim, '#!/bin/sh\necho "$*" >> "' + log.replace("\\", "/") + '"\nexec "' + target + '" "$@"\n')
        os.chmod(shim, 0o755)
    return shim, log


def read_calls(log):
    with open(log, encoding="utf-8", errors="replace") as f:
        return [line for line in f if line.strip()]


def t_every_gitleaks_call_redacts(h):
    shim, log = logging_gitleaks(h)
    env = h.env({"GITLEAKS_HOOK_BIN": shim})
    expect(h.ask("git add . && git commit -m x", h.repos.paths["untracked"], env=env), DENY)
    expect(h.ask("git push", h.repos.paths["pushmsg"], env=env), DENY)
    calls = read_calls(log)
    assert_true(len(calls) >= 4, "expected at least 4 Gitleaks calls, saw %d" % len(calls))
    for line in calls:
        assert_true("--redact" in line, "a Gitleaks call without --redact: " + line[:120])


def t_the_timeout_setting_reaches_gitleaks(h):
    shim, log = logging_gitleaks(h)
    env = h.env({"GITLEAKS_HOOK_BIN": shim, "GITLEAKS_HOOK_TIMEOUT": "77"})
    expect(h.ask("git commit -m x", h.repos.paths["staged"], env=env), DENY)
    calls = read_calls(log)
    assert_true(len(calls) >= 2, "expected at least 2 Gitleaks calls, saw %d" % len(calls))
    for line in calls:
        assert_true("--timeout 77" in line, "the timeout did not reach Gitleaks: " + line[:120])


def snapshot(repo):
    objects = 0
    for _, _, names in os.walk(os.path.join(repo, ".git", "objects")):
        objects += len(names)
    with open(os.path.join(repo, ".git", "index"), "rb") as f:
        index = f.read()
    return objects, index, run(["git", "-C", repo, "status", "--porcelain"])


def t_a_scan_leaves_the_repository_unchanged(h):
    repo = h.repos.paths["untracked"]
    before = snapshot(repo)
    expect(h.ask("git add . && git commit -m x", repo), DENY)
    assert_true(snapshot(repo) == before, "the repository changed")


def t_no_temporary_files_are_left(h):
    temp = tempfile.mkdtemp(dir=h.repos.root)
    env = h.env({"TMPDIR": temp, "TMP": temp, "TEMP": temp})
    expect(h.ask("git add . && git commit -m x", h.repos.paths["untracked"], env=env), DENY)
    expect(h.ask("git push", h.repos.paths["pushclean"], env=env), PASS)
    assert_true(os.listdir(temp) == [], "left behind: %s" % os.listdir(temp))


def t_missing_gitleaks_warns_and_passes(h):
    env = h.env({"GITLEAKS_HOOK_BIN": os.path.join(h.repos.root, "no-such-gitleaks")})
    r = h.ask("git commit -m x", h.repos.paths["staged"], env=env)
    expect(r, WARN)
    assert_true("NOT scanned" in r.reason and "Gitleaks was not found" in r.reason, r.reason)
    assert_true("additionalContext" in r.body["hookSpecificOutput"], "Claude is not told")


def t_missing_gitleaks_strict_setting_blocks(h):
    env = h.env({"GITLEAKS_HOOK_BIN": os.path.join(h.repos.root, "no-such-gitleaks"), "GITLEAKS_HOOK_STRICT": "1"})
    r = h.ask("git commit -m x", h.repos.paths["staged"], env=env)
    expect(r, DENY)
    assert_true("strict mode" in r.reason, r.reason)


def t_missing_gitleaks_strict_flag_blocks(h):
    env = h.env({"GITLEAKS_HOOK_BIN": os.path.join(h.repos.root, "no-such-gitleaks")})
    expect(h.ask("git commit -m x", h.repos.paths["staged"], env=env, flags=[h.strict_flag]), DENY)


def t_strict_set_to_zero_does_not_block(h):
    env = h.env({"GITLEAKS_HOOK_BIN": os.path.join(h.repos.root, "no-such-gitleaks"), "GITLEAKS_HOOK_STRICT": "0"})
    expect(h.ask("git commit -m x", h.repos.paths["staged"], env=env), WARN)


def t_missing_gitleaks_stays_quiet_on_other_commands(h):
    env = h.env({"GITLEAKS_HOOK_BIN": os.path.join(h.repos.root, "no-such-gitleaks"), "GITLEAKS_HOOK_STRICT": "1"})
    expect(h.ask("git status", h.repos.paths["staged"], env=env), PASS)
    expect(h.ask('echo "git commit"', h.repos.paths["staged"], env=env), PASS)


def t_gitleaks_is_found_on_path(h):
    folder = tempfile.mkdtemp(dir=h.repos.root)
    name = "gitleaks.exe" if os.name == "nt" else "gitleaks"
    shutil.copy(h.gitleaks, os.path.join(folder, name))
    env = h.env({"PATH": folder + os.pathsep + os.environ["PATH"]}, drop=["GITLEAKS_HOOK_BIN"])
    expect(h.ask("git commit -m x", h.repos.paths["staged"], env=env), DENY)


def t_gitleaks_bin_can_be_a_program_name(h):
    folder = tempfile.mkdtemp(dir=h.repos.root)
    name = "gitleaks.exe" if os.name == "nt" else "gitleaks"
    shutil.copy(h.gitleaks, os.path.join(folder, name))
    env = h.env({"PATH": folder + os.pathsep + os.environ["PATH"], "GITLEAKS_HOOK_BIN": "gitleaks"})
    expect(h.ask("git commit -m x", h.repos.paths["staged"], env=env), DENY)


def t_a_gitleaks_error_warns_not_blocks(h):
    env = h.env({"GITLEAKS_CONFIG": os.path.join(h.repos.root, "no-such-config.toml")})
    r = h.ask("git commit -m x", h.repos.paths["staged"], env=env)
    expect(r, WARN)
    assert_true("stopped with an error" in r.reason, r.reason)


def t_a_gitleaks_error_blocks_in_strict_mode(h):
    env = h.env({"GITLEAKS_CONFIG": os.path.join(h.repos.root, "no-such-config.toml"), "GITLEAKS_HOOK_STRICT": "1"})
    expect(h.ask("git commit -m x", h.repos.paths["staged"], env=env), DENY)


def t_git_failing_inside_gitleaks_is_not_clean(h):
    r = h.ask("git commit -m x", h.repos.paths["corrupt"])
    expect(r, WARN)
    assert_true("git failed inside Gitleaks" in r.reason, r.reason)


def t_git_failing_inside_gitleaks_blocks_in_strict_mode(h):
    env = h.env({"GITLEAKS_HOOK_STRICT": "1"})
    expect(h.ask("git commit -m x", h.repos.paths["corrupt"], env=env), DENY)


def t_a_non_ascii_folder_name_survives(h):
    repo = h.repos.paths["unicode"]
    command = "cd " + h.repos.unicode_dir + " && git commit -m x"
    expect(h.ask(command, repo), DENY)


def t_a_non_ascii_message_passes(h):
    command = 'git commit -m "caf' + chr(233) + ' notes"'
    expect(h.ask(command, h.repos.paths["clean"]), PASS)


def t_a_binary_file_is_not_seen(h):
    # A stated limit, so it is measured. If this goes red, the README is out of date.
    expect(h.ask("git commit -m x", h.repos.paths["binary"]), PASS)


def t_a_very_long_command_is_read(h):
    body = "line of text that mentions git commit\n" * 2000
    command = "cat <<'EOF' > notes.txt\n" + body + "EOF\ngit commit -m x"
    start = time.time()
    expect(h.ask(command, h.repos.paths["staged"]), DENY)
    assert_true(time.time() - start < 60, "took too long")


def t_deep_nesting_does_not_crash(h):
    command = "git commit -m x " + "$(" * 400
    r = h.ask(command, h.repos.paths["staged"])
    assert_true(r.decision in (DENY, WARN), r.decision)


def t_deep_nesting_blocks_in_strict_mode(h):
    command = "echo git commit " + "(" * 400
    env = h.env({"GITLEAKS_HOOK_STRICT": "1"})
    expect(h.ask(command, h.repos.paths["clean"], env=env), DENY)


def t_settings_examples_are_valid(h):
    for name, marker in (("settings.bash.example.json", "gitleaks-guard.sh"),
                         ("settings.powershell.example.json", "gitleaks-guard.ps1")):
        with open(os.path.join(FOLDER, "examples", name), encoding="utf-8") as f:
            config = json.load(f)
        entry = config["hooks"]["PreToolUse"][0]
        assert_true(entry["matcher"] == "Bash|PowerShell", "matcher")
        hook = entry["hooks"][0]
        assert_true(hook["type"] == "command", "type")
        assert_true(any(marker in a for a in hook["args"]), "script not named in args")
        assert_true(hook["timeout"] > 4 * 60, "the hook timeout must outlast four scans")


def t_jq_missing_warns_and_passes(h):
    env = h.env({"PATH": path_without("jq", h)})
    r = h.ask("git commit -m x", h.repos.paths["staged"], env=env)
    expect(r, WARN)
    assert_true("jq is not installed" in r.reason, r.reason)


def t_jq_missing_strict_blocks(h):
    env = h.env({"PATH": path_without("jq", h), "GITLEAKS_HOOK_STRICT": "1"})
    expect(h.ask("git commit -m x", h.repos.paths["staged"], env=env), DENY)


def t_jq_missing_stays_quiet_on_other_commands(h):
    env = h.env({"PATH": path_without("jq", h), "GITLEAKS_HOOK_STRICT": "1"})
    expect(h.ask("ls -la", h.repos.paths["staged"], env=env), PASS)


def path_without(program, h):
    found = shutil.which(program)
    if not found:
        raise AssertionError(program + " is not installed, so this test cannot prove anything")
    folder = os.path.normcase(os.path.dirname(found))
    keep = [p for p in os.environ["PATH"].split(os.pathsep) if os.path.normcase(p.rstrip("\\/")) != folder]
    return os.pathsep.join(keep)


NAMED = [v for k, v in sorted(globals().items()) if k.startswith("t_")]
BASH_ONLY = {"t_jq_missing_warns_and_passes", "t_jq_missing_strict_blocks", "t_jq_missing_stays_quiet_on_other_commands"}


def build_tests(hook):
    """Every test as (name, function). Cases become tests here, so a case is counted."""
    tests = []

    def add_case(tool, fixture, command, wanted):
        def go():
            expect(hook.ask(command, hook.repos.paths[fixture], tool=tool), wanted)
        label = command.replace("\n", " / ")[:70]
        tests.append(("%s[%s] %s -> %s" % (tool, fixture, label, wanted), go))

    for fixture, command, wanted in BASH_CASES:
        add_case("Bash", fixture, command, wanted)
    for fixture, command, wanted in POWERSHELL_CASES:
        add_case("PowerShell", fixture, command, wanted)

    def add_garbage(label, data):
        def go():
            expect(hook.call(data), WARN)
            expect(hook.call(data, env=hook.env({"GITLEAKS_HOOK_STRICT": "1"})), DENY)
        tests.append(("garbage: " + label, go))

    for label, data in GARBAGE:
        add_garbage(label, data)

    def add_odd(label, obj):
        def go():
            expect(hook.call(json.dumps(obj).encode("utf-8")), PASS)
        tests.append(("odd input: " + label, go))

    for label, obj in ODD_OBJECTS:
        add_odd(label, obj)

    def add_odd_command(label, command):
        def go():
            r = hook.ask(command, hook.repos.paths["clean"])
            assert_true(r.decision in (PASS, WARN), r.decision)
        tests.append(("odd command: " + label, go))

    for label, command in ODD_COMMANDS:
        add_odd_command(label, command)

    for function in NAMED:
        if hook.name != "bash" and function.__name__ in BASH_ONLY:
            continue
        tests.append((function.__name__[2:], lambda f=function: f(hook)))
    return tests


# ------------------------------------------------------------------ running


def find_git_bash(given):
    if given:
        return given
    if os.name != "nt":
        return shutil.which("bash")
    # On Windows a bare `bash` can be the WSL launcher, which is a different world.
    exec_path = subprocess.run(["git", "--exec-path"], stdout=subprocess.PIPE, text=True).stdout.strip()
    parts = exec_path.replace("\\", "/").split("/")
    for i in range(len(parts), 0, -1):
        candidate = "/".join(parts[:i]) + "/bin/bash.exe"
        if os.path.exists(candidate):
            return candidate.replace("/", "\\")
    return None


def first_line(args):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    return p.stdout.strip().splitlines()[0] if p.stdout.strip() else "(no output)"


def count_tests():
    """The number of tests each hook would run, with no hook and no repository."""
    class Stub:
        name = ""
        repos = None
    counts = {}
    for name in EXPECTED:
        stub = Stub()
        stub.name = name
        counts[name] = len(build_tests(stub))
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gitleaks", help="path to the gitleaks program")
    parser.add_argument("--hook-dir", default=FOLDER, help="folder holding the two hook scripts")
    parser.add_argument("--only", choices=sorted(EXPECTED), help="test one hook only")
    parser.add_argument("--bash", help="path to bash (default: Git Bash on Windows, else bash)")
    parser.add_argument("--filter", action="append", default=[], help="run only tests whose name holds this text")
    parser.add_argument("--count-only", action="store_true", help="check the test count and stop")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    counts = count_tests()
    wrong = {k: v for k, v in counts.items() if v != EXPECTED[k]}
    if args.count_only:
        print("test count:", counts, "expected:", EXPECTED)
        return 1 if wrong else 0
    if not args.gitleaks:
        parser.error("--gitleaks is required")

    gitleaks = os.path.abspath(args.gitleaks)
    if not os.path.exists(gitleaks):
        print("Gitleaks not found at", gitleaks)
        return 2

    names = [args.only] if args.only else sorted(EXPECTED)
    print("python     :", sys.executable, sys.version.split()[0])
    print("gitleaks   :", gitleaks, first_line([gitleaks, "version"]))
    print("git        :", shutil.which("git"), first_line(["git", "--version"]))
    print("jq         :", shutil.which("jq"), first_line(["jq", "--version"]) if shutil.which("jq") else "MISSING")

    argvs = {}
    if "bash" in names:
        bash = find_git_bash(args.bash)
        if not bash:
            print("bash was not found, so the bash hook cannot be tested. Use --only powershell to skip it.")
            return 2
        print("bash       :", bash, first_line([bash, "--version"]))
        print("bash uname :", first_line([bash, "-c", "uname -sr"]))
        argvs["bash"] = ([bash, os.path.join(args.hook_dir, "gitleaks-guard.sh")], "--strict")
    if "powershell" in names:
        powershell = shutil.which("powershell.exe")
        if not powershell:
            print("Windows PowerShell was not found, so the PowerShell hook cannot be tested.")
            print("Use --only bash to skip it. A run with --only bash does not cover the PowerShell hook.")
            return 2
        version = first_line([powershell, "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"])
        print("powershell :", powershell, version)
        argvs["powershell"] = ([powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                                os.path.join(args.hook_dir, "gitleaks-guard.ps1")], "-Strict")

    root = tempfile.mkdtemp(prefix="gitleaks-hook-tests-")
    spaced = os.path.join(root, "a folder with spaces")
    os.makedirs(spaced)
    bad = 0
    started = time.time()
    try:
        repos = Repos(spaced)
        for name in names:
            argv, flag = argvs[name]
            hook = Hook(name, argv, flag, repos, gitleaks)
            passed = failed = 0
            for label, go in build_tests(hook):
                if args.filter and not any(text in label for text in args.filter):
                    continue
                try:
                    go()
                    passed += 1
                    if args.verbose:
                        print("  PASS", name, label)
                except Exception as error:  # a thrown test is a failed test
                    failed += 1
                    print("  FAIL", name, label, "::", type(error).__name__, str(error)[:300])
            ran = passed + failed
            print("%-10s: %d passed, %d failed, 0 skipped, %d ran" % (name, passed, failed, ran))
            if failed:
                bad = 1
            if not args.filter and ran != EXPECTED[name]:
                print("  FAIL %s ran %d tests, expected %d" % (name, ran, EXPECTED[name]))
                bad = 1
    finally:
        remove_tree(root)
    if os.path.exists(root):
        print("FAIL the test folder was not removed:", root)
        bad = 1
    if wrong and not args.filter:
        print("FAIL the test count does not match EXPECTED:", wrong, "expected", EXPECTED)
        bad = 1
    if args.only:
        print("NOTE: only the %s hook was tested." % args.only)
    print("seconds    :", round(time.time() - started))
    print("RESULT     :", "FAILED" if bad else "ALL PASSED")
    return bad


if __name__ == "__main__":
    sys.exit(main())
