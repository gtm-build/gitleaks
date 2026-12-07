# Gitleaks hook for Claude Code

A Claude Code hook that runs [Gitleaks](https://github.com/gitleaks/gitleaks) before an AI agent commits or pushes, and stops the command if a key is found.

This is an unofficial addition. It is not part of the Gitleaks project, and the Gitleaks maintainers do not support it. All the secret detection is done by Gitleaks, so the credit for that is theirs. This addition was built with Claude Code.

## Why it exists

An agent can commit and push by itself, many times in one session. A git hook is the usual place for a secret scan. But a repository may not have one, and `--no-verify` skips it.

This hook sits one level up. Claude Code calls it before each shell command. If the command would run `git commit` or `git push`, the hook scans what would go out. A denied command does not run, and the agent is told why. `--no-verify` makes no difference, because the hook reads the command before git starts.

It comes in two versions with the same behaviour: one for bash, and one for Windows PowerShell.

Other tools cover this too. [Agent Guard](https://github.com/JeongJaeSoon/agent-guard) is a larger plugin that also blocks `.env` reads and masks secrets in output. As of 2026-11-04 its README says Windows is not supported, and that its push check looks at staged changes, not at commits that already exist. On macOS or Linux, compare it with this hook before you choose.

## What it scans

| The command | What is scanned |
|---|---|
| `git commit` | The staged changes. |
| `git commit -a` | Also the changes to tracked files. |
| `git commit <path>`, `--only`, `--include`, or `git add` earlier in the same command | Also every new or changed file that git does not ignore. |
| `git push` | Every commit not yet on that remote, and the messages of those commits. |
| Any `git commit` or `git push` | The command text too, for example a `-m` message or a key in a URL. |

The hook runs before `git add` does, so in `git add . && git commit` the key is not staged yet. The hook builds the index the commit would have in a temporary folder and scans that. Your real index and objects are not touched.

It finds the command inside `&&`, `;`, pipes, subshells, `$(...)`, `bash -c`, `eval`, and after a `cd`. Text that only mentions a command does not trigger it, for example `echo "git commit"` or a heredoc.

## Install

1. Install [Gitleaks](https://github.com/gitleaks/gitleaks/releases). The bash version also needs [jq](https://jqlang.org/).
2. Copy `gitleaks-guard.sh` or `gitleaks-guard.ps1` into `.claude/hooks/` in your project.
3. Add the matching example to `.claude/settings.json`: `examples/settings.bash.example.json` or `examples/settings.powershell.example.json`.

Use the bash version on macOS, on Linux, and on Windows with Git Bash. Use the PowerShell version on Windows without Git Bash.

Keep the matcher as `Bash|PowerShell`. On Windows without Git Bash, Claude Code has a `PowerShell` tool and no `Bash` tool, so a hook that matches only `Bash` never fires ([hooks reference](https://code.claude.com/docs/en/hooks), as of 2026-11-04).

To check the script before you start a session, run this in a git repository with nothing secret staged:

```bash
echo '{"tool_name":"Bash","cwd":".","tool_input":{"command":"git commit -m test"}}' | bash .claude/hooks/gitleaks-guard.sh
```

It prints nothing when the scan is clean. It prints a JSON warning if Gitleaks or jq is missing.

## How to use it

There is nothing to run. When the hook denies a command, the agent sees a message like this:

```text
Gitleaks found 1 possible secret(s) in what this command would send out. The command was not run.
github-pat in config.txt:1
```

The message names the rule, the file and the line. It never holds the secret. Every Gitleaks call uses `--redact`, and the hook reads only the rule, file, line and commit from the report.

### If Gitleaks is not installed

By default the hook warns and lets the command through. The warning goes to you and to the agent. The same happens if the scan could not run for another reason: jq is missing, Gitleaks stopped with an error, or the hook could not tell which repository the command works in.

The default is a warning so that a missing tool does not stop all work. The cost is that the command runs unscanned. To block instead, turn on strict mode in one of two ways:

- Add `--strict` (bash) or `-Strict` (PowerShell) to `args` in your settings.
- Set `GITLEAKS_HOOK_STRICT=1` in the environment that starts Claude Code.

Strict mode covers the hook when it runs. To also block when the hook itself cannot start or times out, add `"onFailure": "block"` to the hook in your settings. This needs Claude Code 2.1.295 or later ([hooks reference](https://code.claude.com/docs/en/hooks), as of 2026-11-04). With it, a wrong script path blocks every shell command until you fix the path.

### Settings

| Setting | What it does |
|---|---|
| `GITLEAKS_HOOK_STRICT` | Set to `1`, `true`, `yes` or `on` to block when a scan could not run. |
| `GITLEAKS_HOOK_BIN` | The path to the gitleaks program, if it is not on `PATH`. |
| `GITLEAKS_HOOK_TIMEOUT` | Seconds for each scan. The default is 60. |

A command that commits and pushes runs four scans. Keep the hook `timeout` in your settings above four times this value. The examples use 300.

### False alarms

Use the tools Gitleaks already has: `.gitleaksignore`, a `gitleaks:allow` comment, or `.gitleaks.toml`. The hook respects all of them.

### Run the tests

```bash
python tests/run_tests.py --gitleaks /path/to/gitleaks
python tests/prove_tests_can_fail.py --gitleaks /path/to/gitleaks
```

The first runs both versions with real Gitleaks in temporary git repositories, using a fake key built at run time. The second breaks the hooks in a temporary copy, one change at a time, and checks that the named test goes red. Add `--only bash` where Windows PowerShell is not available. Python 3 is needed for the tests only.

## Limits

This has not been tried in a live Claude Code session. The tests feed each script the JSON that the docs describe. Try it once in a throwaway repository before you rely on it.

A hook lowers the risk. It does not remove it. Keep a git hook, [GitHub push protection](https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection) or a CI scan behind it, and replace any real key that was exposed.

It was tested only on Windows 11, with Git Bash (bash 5.3.15), Windows PowerShell 5.1, Gitleaks 8.30.1 and git 2.55.0, on 2026-11-04. The bash version avoids bash 4 features for macOS, but that was not tested.

The hook reads command text. It does not see what a program does later. It cannot see:

- A commit or push inside a script or a build tool, such as `./release.sh` or `make publish`.
- A git alias, such as `git ci`.
- A command that wraps git with an option value, such as `sudo -u someone git commit`.
- `powershell -EncodedCommand`.
- A file that the same command writes before it commits. This is because the hook runs first. A key typed into the command text is still caught.
- A file forced past `.gitignore` with `git add -f`.
- Binary files. Gitleaks does not read them in a git scan.
- A push refspec set in git config. The hook assumes a plain `git push` sends the current branch.
- Other ways to make commits or send code, such as `git merge`, `git rebase`, `gh pr create` or an MCP tool. Commits made with `git merge` or `git rebase` are scanned at the next `git push`.

Some things can be silenced from inside the repository. An agent can write a `gitleaks:allow` comment or edit `.gitleaksignore`. Review those files in your pull requests. A hook is not a wall against an agent that is trying to get past it.

It only finds what the Gitleaks rules know. A key in a format with no rule is not caught.

It can block too much. With `git add one-file && git commit`, it scans every new or changed file, not only that one. A key in another file will block the commit.

It can only scan the state before the command starts. In `git add . && git commit && git push`, the push scan cannot see the commit that does not exist yet, but the commit scan covers those files.

The hook starts on every shell command, so each command waits for bash or PowerShell to start first. A commit or push also waits for the scans.

Gitleaks reports exit code 0 with no findings when the `git` call inside it fails. The hook reads stderr to catch this, so it depends on the wording of those log lines in Gitleaks 8.30.1. A later version could change that wording.

Gitleaks' README says it is feature complete and that future releases will be security patches only, as its author moves to [Betterleaks](https://github.com/betterleaks/betterleaks) ([README](https://github.com/gitleaks/gitleaks), as of 2026-11-04). This hook has not been tried with Betterleaks.

Vendor features, prices and plans change. Check the vendor's own page.

## Licence

MIT. The `LICENSE` file is the Gitleaks project's own licence, with its copyright line unchanged.

Last updated: 2026-11-04
