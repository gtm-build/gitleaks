#!/usr/bin/env python3
"""Proves the tests can fail. A green suite means nothing if it can never go red.

Each break copies the hooks and the test runner to a temporary folder, changes
one thing, and runs the tests that should notice. A break passes only if the
named test goes red. An unbroken copy must stay green, and a break that could
not be applied counts as a failure, so a stale break cannot pass by doing nothing.

Usage: python tests/prove_tests_can_fail.py --gitleaks <path to gitleaks>
       python tests/prove_tests_can_fail.py --gitleaks <path> --only bash
"""
import argparse
import os
import shutil
import stat
import subprocess
import sys
import tempfile

FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SH, PS = "gitleaks-guard.sh", "gitleaks-guard.ps1"

# (what is broken, hook, file, old text, new text, test that must go red)
HOOK_BREAKS = [
    ("never deny", "bash", SH,
     "emit_deny() {\n  jq -n", "emit_deny() {\n  return 0\n  jq -n",
     "Bash[staged] git commit -m \"add config\" -> deny"),
    ("never deny", "powershell", PS,
     "function Send-Deny([string]$Reason) {\n", "function Send-Deny([string]$Reason) {\n    return\n",
     "Bash[staged] git commit -m \"add config\" -> deny"),
    ("drop --redact", "bash", SH,
     '"$@" --redact --no-banner', '"$@" --no-banner', "every_gitleaks_call_redacts"),
    ("drop --redact", "powershell", PS,
     "@('--redact', '--no-banner'", "@('--no-banner'", "every_gitleaks_call_redacts"),
    ("print the secret", "bash", SH,
     '"$@" --redact --no-banner', '"$@" --no-banner', "reason_names_the_rule_and_the_file",
     ('.RuleID + " in " +', '.RuleID + " " + .Secret + " in " +')),
    ("print the secret", "powershell", PS,
     "@('--redact', '--no-banner'", "@('--no-banner'", "reason_names_the_rule_and_the_file",
     ('$line = "$($finding.RuleID) in $where"', '$line = "$($finding.RuleID) $($finding.Secret) in $where"')),
    ("treat a double quote as a plain character", "bash", SH,
     "\"'\") read_single ;;\n      '\"') read_double ;;", "\"'\") read_single ;;",
     'Bash[staged] echo "a && git commit -m x" -> pass'),
    ("treat a double quote as a plain character", "powershell", PS,
     "'\"' { Read-DoubleQuoted $state; break }", "",
     'Bash[staged] echo "a && git commit -m x" -> pass'),
    ("treat a single quote as a plain character", "bash", SH,
     "\"'\") read_single ;;", "",
     "Bash[staged] echo 'a; git commit -m x' -> pass"),
    ("treat a single quote as a plain character", "powershell", PS,
     "\"'\" { Read-SingleQuoted $state; break }", "",
     "Bash[staged] echo 'a; git commit -m x' -> pass"),
    ("do not skip heredoc bodies", "bash", SH,
     'P_HEREDOCS+=("$marker")', ":",
     "Bash[staged] cat <<'EOF' / git commit -m x / EOF -> pass"),
    ("do not skip heredoc bodies", "powershell", PS,
     "[void]$script:Heredocs.Add($marker.ToString())", "",
     "Bash[staged] cat <<'EOF' / git commit -m x / EOF -> pass"),
    ("do not skip here-strings", "powershell", PS,
     "Skip-HereString\n", "$script:Pos++\n",
     "PowerShell[staged] @' / don't / git commit -m x"),
    ("do not skip here-strings", "bash", SH,
     "skip_here_string\n", "P_POS=$((P_POS + 1))\n",
     "PowerShell[staged] @' / don't / git commit -m x"),
    ("miss a command after an operator", "bash", SH,
     "';' | '|')\n        end_segment", "';' | '|')\n        end_word",
     "Bash[staged] true; git commit -m x -> deny"),
    ("miss a command after an operator", "powershell", PS,
     "{ $_ -ceq ';' -or $_ -ceq '|' } {\n                Complete-Segment $state",
     "{ $_ -ceq ';' -or $_ -ceq '|' } {\n                Complete-Word $state",
     "Bash[staged] true; git commit -m x -> deny"),
    ("ignore bash -c", "bash", SH,
     'parse_string "${1:-}" bash', ":", 'Bash[staged] bash -c "git commit -m x" -> deny'),
    ("ignore bash -c", "powershell", PS,
     "Read-ShellText $rest[$k + 1] 'bash'", "$null", 'Bash[staged] bash -c "git commit -m x" -> deny'),
    ("scan only the index", "bash", SH,
     'if [ "$2" = staged ]; then', "if true; then",
     "Bash[untracked] git add . && git commit -m x -> deny"),
    ("scan only the index", "powershell", PS,
     "if ($Mode -ceq 'staged') {", "if ($true) {",
     "Bash[untracked] git add . && git commit -m x -> deny"),
    ("change the real repository in a scan", "bash", SH,
     'GIT_OBJECT_DIRECTORY=$(native_path "$WORK/objects")', "unset GIT_OBJECT_DIRECTORY",
     "a_scan_leaves_the_repository_unchanged"),
    ("change the real repository in a scan", "powershell", PS,
     "GIT_OBJECT_DIRECTORY             = $tempObjects\n", "\n",
     "a_scan_leaves_the_repository_unchanged"),
    ("leave temporary files", "bash", SH,
     "trap 'rm -rf \"$WORK\"' EXIT", ":", "no_temporary_files_are_left"),
    ("leave temporary files", "powershell", PS,
     "Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue", "",
     "no_temporary_files_are_left"),
    ("no push scan", "bash", SH,
     'gitleaks_scan "the commits going out" git', ": gitleaks_scan \"the commits going out\" git",
     "Bash[pushdirty] git push -> deny"),
    ("no push scan", "powershell", PS,
     "Invoke-GitleaksScan -Label 'the commits going out' -ScanArguments @('git', \"--log-opts=$logOptions\", $Repo)", "",
     "Bash[pushdirty] git push -> deny"),
    ("miss merge commits", "bash", SH,
     '"--log-opts=-m $revs', '"--log-opts=$revs', "Bash[merge] git push -> deny"),
    ("miss merge commits", "powershell", PS,
     "$logOptions = '-m ' +", "$logOptions = '' +", "Bash[merge] git push -> deny"),
    ("no commit message scan", "bash", SH,
     'gitleaks_scan "a commit message" stdin', ': gitleaks_scan "a commit message" stdin',
     "Bash[pushmsg] git push -> deny"),
    ("no commit message scan", "powershell", PS,
     "Invoke-GitleaksScan -Label 'a commit message'", "$null = 'a commit message' # ",
     "Bash[pushmsg] git push -> deny"),
    ("no command text scan", "bash", SH,
     'gitleaks_scan "the command text" stdin', ': gitleaks_scan "the command text" stdin',
     'Bash[clean] git commit -m "{key}" -> deny'),
    ("no command text scan", "powershell", PS,
     "Invoke-GitleaksScan -Label 'the command text'", "$null = 'the command text' # ",
     'Bash[clean] git commit -m "{key}" -> deny'),
    ("scan history already on the remote", "bash", SH,
     ' --not $exclude" "$repo"', '" "$repo"', "Bash[onorigin] git push -> pass"),
    ("scan history already on the remote", "powershell", PS,
     "\" --not $exclude\"", "''", "Bash[onorigin] git push -> pass"),
    ("use every remote as the baseline", "bash", SH,
     'exclude="--remotes=$remote"', ":", "Bash[onorigin] git push backup main -> deny"),
    ("use every remote as the baseline", "powershell", PS,
     '$exclude = "--remotes=$Remote"', "", "Bash[onorigin] git push backup main -> deny"),
    ("trust exit 0 from Gitleaks", "bash", SH,
     "grep -F '[git] ' \"$WORK/stderr\" 2>/dev/null | grep -qvE '\\[git\\] (warning|hint):'", "false",
     "git_failing_inside_gitleaks_is_not_clean"),
    ("trust exit 0 from Gitleaks", "powershell", PS,
     "if ($line.Contains('[git] ') -and $line -notmatch '\\[git\\] (warning|hint):') {", "if ($false) {",
     "git_failing_inside_gitleaks_is_not_clean"),
    ("treat a Gitleaks error as a leak", "bash", SH,
     'LEAK_EXIT=42', 'LEAK_EXIT=1', "a_gitleaks_error_warns_not_blocks"),
    ("treat a Gitleaks error as a leak", "powershell", PS,
     '$LeakExit = 42', '$LeakExit = 1', "a_gitleaks_error_warns_not_blocks"),
    ("always block when Gitleaks is missing", "bash", SH,
     'STRICT=0\n', 'STRICT=1\n', "missing_gitleaks_warns_and_passes"),
    ("always block when Gitleaks is missing", "powershell", PS,
     '$script:StrictOn = [bool]$Strict', '$script:StrictOn = $true', "missing_gitleaks_warns_and_passes"),
    ("ignore the strict setting", "bash", SH,
     '1 | true | yes | on) STRICT=1 ;;', '1 | true | yes | on) ;;', "missing_gitleaks_strict_setting_blocks"),
    ("ignore the strict setting", "powershell", PS,
     "    $script:StrictOn = $true\n}", "}", "missing_gitleaks_strict_setting_blocks"),
    ("ignore the strict flag", "bash", SH,
     'if [ "${1:-}" = "--strict" ]; then\n  STRICT=1', 'if [ "${1:-}" = "--strict" ]; then\n  :',
     "missing_gitleaks_strict_flag_blocks"),
    ("ignore the strict flag", "powershell", PS,
     '$script:StrictOn = [bool]$Strict', '$script:StrictOn = $false', "missing_gitleaks_strict_flag_blocks"),
    ("crash on bad input", "bash", SH,
     'cannot_check "the hook input was not a JSON object."', "exit 1", "garbage: plain text"),
    ("crash on bad input", "powershell", PS,
     "catch { Stop-CannotCheck 'the hook input was not a JSON object.' }", "catch { exit 1 }", "garbage: plain text"),
    ("read stdin with the console code page", "powershell", PS,
     "New-Object System.IO.StreamReader([Console]::OpenStandardInput(), $script:Utf8)",
     "New-Object System.IO.StreamReader([Console]::OpenStandardInput(), [Text.Encoding]::GetEncoding(437))",
     "a_non_ascii_folder_name_survives"),
    ("read a backslash as an escape in PowerShell", "powershell", PS,
     "if ($Mode -ceq 'ps') { $script:Esc = '`' } else { $script:Esc = '\\' }", "$script:Esc = '\\'",
     "PowerShell[staged] Write-Output C:\\dir\\; git commit -m x -> deny"),
    ("read a backslash as an escape in PowerShell", "bash", SH,
     "P_ESC='`'\n", "P_ESC='\\'\n",
     "PowerShell[staged] Write-Output C:\\dir\\; git commit -m x -> deny"),
    ("ignore the timeout setting", "bash", SH,
     'TIMEOUT=${GITLEAKS_HOOK_TIMEOUT:-60}', 'TIMEOUT=60', "the_timeout_setting_reaches_gitleaks"),
    ("ignore the timeout setting", "powershell", PS,
     '$script:Timeout = [int]$env:GITLEAKS_HOOK_TIMEOUT', '$script:Timeout = 60', "the_timeout_setting_reaches_gitleaks"),
    ("forget the -a flag", "bash", SH, "a) all=1 ;;", "a) ;;", "Bash[unstaged] git commit -am x -> deny"),
    ("forget the -a flag", "powershell", PS,
     "if ($ch -ceq 'a') { $all = $true }", "if ($ch -ceq 'a') { }", "Bash[unstaged] git commit -am x -> deny"),
]

# (what is broken, old text, new text, command-line arguments for the runner)
RUNNER_BREAKS = [
    ("a test that throws is counted as a failure",
     "def t_settings_examples_are_valid(h):\n",
     "def t_settings_examples_are_valid(h):\n    raise RuntimeError('planted')\n",
     ["--filter", "settings_examples_are_valid"]),
    ("a removed case fails the count",
     '    ("staged", "true; git commit -m x", DENY),\n', "", ["--count-only"]),
    ("a removed test fails the count",
     "def t_a_binary_file_is_not_seen(h):", "def binary_file_is_not_seen(h):", ["--count-only"]),
]
if os.name == "nt":
    # Read-only files can be deleted on Linux and macOS, so this break is Windows only.
    RUNNER_BREAKS.append(
        ("a test folder left behind fails the run",
         "            os.chmod(os.path.join(folder, name), stat.S_IREAD | stat.S_IWRITE)\n",
         "            pass\n", ["--filter", "Bash[staged] git status -> pass"]))


def copy_tree(temp):
    for name in (SH, PS):
        shutil.copy(os.path.join(FOLDER, name), temp)
    os.makedirs(os.path.join(temp, "tests"))
    shutil.copy(os.path.join(FOLDER, "tests", "run_tests.py"), os.path.join(temp, "tests"))
    shutil.copytree(os.path.join(FOLDER, "examples"), os.path.join(temp, "examples"))


def replace_in(path, old, new):
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    if old not in text:
        return False
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text.replace(old, new))
    return True


def remove_left_behind(output):
    """One break leaves a test folder on purpose. Remove it after the run has failed."""
    marker = "the test folder was not removed:"
    for line in output.splitlines():
        if marker in line:
            leftover = line.split(marker, 1)[1].strip()
            for folder, _, names in os.walk(leftover):
                for name in names:
                    os.chmod(os.path.join(folder, name), stat.S_IREAD | stat.S_IWRITE)
            shutil.rmtree(leftover, ignore_errors=True)


def run_suite(temp, gitleaks, extra):
    args = [sys.executable, "-B", os.path.join(temp, "tests", "run_tests.py"), "--hook-dir", temp]
    if "--count-only" not in extra:
        args += ["--gitleaks", gitleaks]
    p = subprocess.run(args + extra, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    return p.returncode, p.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gitleaks", required=True)
    parser.add_argument("--only", choices=["bash", "powershell"])
    args = parser.parse_args()
    hooks = [args.only] if args.only else ["bash", "powershell"]

    good = bad = 0

    def report(ok, label, detail=""):
        nonlocal good, bad
        if ok:
            good += 1
            print("  OK  ", label)
        else:
            bad += 1
            print("  BAD ", label, detail[-400:])

    # A control for each hook: every test named below must be green on an unbroken copy.
    for hook in hooks:
        names = sorted({b[5] for b in HOOK_BREAKS if b[1] == hook})
        temp = tempfile.mkdtemp(prefix="gitleaks-prove-")
        try:
            copy_tree(temp)
            extra = ["--only", hook]
            for name in names:
                extra += ["--filter", name]
            code, output = run_suite(temp, args.gitleaks, extra)
            ran = [line for line in output.splitlines() if line.startswith(hook)]
            report(code == 0 and "0 failed" in "".join(ran), "control, unbroken copy stays green: %s %s" % (hook, ran), output)
        finally:
            shutil.rmtree(temp, ignore_errors=True)

    temp = tempfile.mkdtemp(prefix="gitleaks-prove-")
    try:
        copy_tree(temp)
        code, output = run_suite(temp, args.gitleaks, ["--count-only"])
        report(code == 0, "control, unbroken runner passes its count", output)
    finally:
        shutil.rmtree(temp, ignore_errors=True)

    for item in HOOK_BREAKS:
        what, hook, name, old, new, target = item[:6]
        second = item[6] if len(item) > 6 else None
        if hook not in hooks:
            continue
        temp = tempfile.mkdtemp(prefix="gitleaks-prove-")
        try:
            copy_tree(temp)
            path = os.path.join(temp, name)
            applied = replace_in(path, old, new) and (second is None or replace_in(path, *second))
            if not applied:
                report(False, "%s: %s: the break could not be applied" % (hook, what))
                continue
            code, output = run_suite(temp, args.gitleaks, ["--only", hook, "--filter", target])
            red = code != 0 and "FAIL" in output and target[:40] in output
            report(red, "%s: %s -> red on: %s" % (hook, what, target[:60]), output)
        finally:
            shutil.rmtree(temp, ignore_errors=True)

    for what, old, new, extra in RUNNER_BREAKS:
        temp = tempfile.mkdtemp(prefix="gitleaks-prove-")
        try:
            copy_tree(temp)
            if not replace_in(os.path.join(temp, "tests", "run_tests.py"), old, new):
                report(False, "runner: %s: the break could not be applied" % what)
                continue
            only = [] if "--count-only" in extra else ["--only", hooks[0]]
            code, output = run_suite(temp, args.gitleaks, extra + only)
            remove_left_behind(output)
            report(code != 0, "runner: %s" % what, output)
        finally:
            shutil.rmtree(temp, ignore_errors=True)

    print("%d proved, %d not proved" % (good, bad))
    print("RESULT:", "FAILED" if bad else "EVERY BREAK WENT RED AND EVERY CONTROL STAYED GREEN")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
