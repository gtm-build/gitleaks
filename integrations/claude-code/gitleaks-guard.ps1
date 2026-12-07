# gitleaks-guard.ps1: a Claude Code PreToolUse hook.
#
# It reads the shell command Claude Code is about to run. If the command would
# run `git commit` or `git push`, it scans what would go out with Gitleaks. If a
# secret is found, it denies the command. It never prints a secret.
#
# Input:  the hook JSON on stdin.
# Output: nothing, or one JSON object on stdout. The exit code is always 0.
#
# Settings:
#   -Strict or GITLEAKS_HOOK_STRICT=1    block when a scan could not run
#   GITLEAKS_HOOK_BIN                    path to the gitleaks program
#   GITLEAKS_HOOK_TIMEOUT                seconds for each scan (default 60)
#
# Needs Windows PowerShell 5.1 or later, git and Gitleaks.
# PowerShell compares text without case by default. Git flags depend on case
# (-C and -c are different flags), so this file uses -ceq, -cmatch and
# switch -CaseSensitive wherever that matters.

param([switch]$Strict)

$ErrorActionPreference = 'Stop'

# Gitleaks exits 1 for a leak and also for an error. A code of our own tells the
# two apart, so that a broken scan is never reported as a found secret.
$LeakExit = 42

$script:StrictOn = [bool]$Strict
if (@('1', 'true', 'yes', 'on') -contains ([string]$env:GITLEAKS_HOOK_STRICT).ToLowerInvariant()) {
    $script:StrictOn = $true
}

$script:Timeout = 60
if ([string]$env:GITLEAKS_HOOK_TIMEOUT -match '^[0-9]+$') {
    $script:Timeout = [int]$env:GITLEAKS_HOOK_TIMEOUT
}

$script:Utf8 = New-Object System.Text.UTF8Encoding($false)

# ---------------------------------------------------------------- output

# Written as bytes: the console code page would damage non-ASCII text.
function Write-JsonLine($Object) {
    $json = $Object | ConvertTo-Json -Depth 6 -Compress
    $bytes = $script:Utf8.GetBytes($json + "`n")
    $stream = [Console]::OpenStandardOutput()
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
}

function Send-Deny([string]$Reason) {
    Write-JsonLine @{ hookSpecificOutput = @{
            hookEventName            = 'PreToolUse'
            permissionDecision       = 'deny'
            permissionDecisionReason = $Reason
        }
    }
}

function Send-Warn([string]$Message) {
    Write-JsonLine @{
        systemMessage      = $Message
        hookSpecificOutput = @{ hookEventName = 'PreToolUse'; additionalContext = $Message }
    }
}

# The scan could not run. By default warn and let the command through. Strict
# mode denies it. Exits the hook.
function Stop-CannotCheck([string]$Why) {
    if ($script:StrictOn) {
        Send-Deny "Gitleaks hook: blocked in strict mode, because the check could not run: $Why"
    }
    else {
        Send-Warn "Gitleaks hook: WARNING, this command was NOT scanned for secrets: $Why"
    }
    exit 0
}

# ---------------------------------------------------------------- run a program

# Standard Windows argument quoting. PowerShell 5.1 does not do this reliably
# for native programs, so the argument string is built here.
function ConvertTo-NativeArgument([string]$Value) {
    if ($Value -ne '' -and $Value -notmatch '[\s"]') { return $Value }
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

# Runs a program with stdin closed and a hard time limit. Upstream has an open
# report of `gitleaks protect --staged` hanging inside Claude Code, and a hook
# must not hang. Stdin carries InputText when it is given.
function Invoke-Native {
    param([string]$File, [string[]]$Arguments, [hashtable]$Environment, [string]$InputText, [string]$Directory)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $File
    $psi.Arguments = (@($Arguments | ForEach-Object { ConvertTo-NativeArgument $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $script:Utf8
    $psi.StandardErrorEncoding = $script:Utf8
    if ($Directory) { $psi.WorkingDirectory = $Directory }
    if ($Environment) {
        foreach ($name in $Environment.Keys) { $psi.EnvironmentVariables[$name] = [string]$Environment[$name] }
    }
    $process = [System.Diagnostics.Process]::Start($psi)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if ($InputText) {
        $bytes = $script:Utf8.GetBytes($InputText)
        $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    }
    $process.StandardInput.Close()
    if (-not $process.WaitForExit(($script:Timeout + 30) * 1000)) {
        try { $process.Kill() } catch { }
        return @{ ExitCode = -1; Stdout = ''; Stderr = '' }
    }
    $process.WaitForExit()
    return @{ ExitCode = $process.ExitCode; Stdout = $stdout.Result; Stderr = $stderr.Result }
}

function Find-Program([string]$Name) {
    $found = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { return $found.Source }
    return $null
}

# ---------------------------------------------------------------- read the command
#
# A small shell reader. A plain text search cannot tell `git commit` from
# `echo "git commit"`, so this splits the command into words and commands the way
# a shell does. Bash and PowerShell differ in their escape character and in
# here-strings, so the read mode selects those. It only needs to find commands,
# so it keeps no exact value for anything that is known only at run time.

$script:Text = ''
$script:Len = 0
$script:Pos = 0
$script:Esc = '\'
$script:ReadMode = 'bash'
$script:Depth = 0
$script:GaveUp = $false
$script:Heredocs = New-Object System.Collections.ArrayList
$script:SawAdd = $false
$script:CurDir = ''
$script:Actions = New-Object System.Collections.ArrayList

function Get-UpdatedDir([string]$Base, [string]$Target) {
    if ($Target.Contains('$') -or $Target.Contains('`') -or $Target -ceq '-') { return '?' } # known only at run time
    if ($Target -ceq '~') { return $HOME }
    if ($Target.StartsWith('~/') -or $Target.StartsWith('~\')) { return $HOME + $Target.Substring(1) }
    if ($Target -match '^[/\\]' -or $Target -match '^[A-Za-z]:') { return $Target }
    if ($Base -ceq '?') { return '?' }
    return "$Base/$Target"
}

# `git commit`: work out what this commit would take from the working tree.
function Add-CommitAction([string]$Dir, [string[]]$Arguments) {
    $all = $false
    $wide = $false
    $i = 0
    $count = $Arguments.Count
    while ($i -lt $count) {
        $arg = $Arguments[$i]
        $i++
        if ($arg -ceq '--') {
            if ($i -lt $count) { $wide = $true }
            break
        }
        if ($arg -ceq '--all') { $all = $true; continue }
        if (@('--include', '--only', '--interactive', '--patch') -ccontains $arg) { $wide = $true; continue }
        if (@('--message', '--file', '--author', '--date', '--reuse-message', '--reedit-message', '--fixup',
                '--squash', '--template', '--trailer', '--cleanup', '--pathspec-from-file') -ccontains $arg) {
            $i++
            continue
        }
        if ($arg.StartsWith('--')) { continue }
        if ($arg.Length -gt 1 -and $arg.StartsWith('-')) {
            # A cluster of short flags such as -am. Flags that take a value end it.
            $rest = $arg.Substring(1)
            for ($k = 0; $k -lt $rest.Length; $k++) {
                $ch = [string]$rest[$k]
                if ($ch -ceq 'a') { $all = $true }
                elseif (@('i', 'o', 'p') -ccontains $ch) { $wide = $true }
                elseif (@('m', 'F', 'C', 'c', 't') -ccontains $ch) {
                    if ($k -eq $rest.Length - 1) { $i++ }
                    break
                }
                elseif (@('u', 'S') -ccontains $ch) { break }
            }
            continue
        }
        $wide = $true # a path, or a value known only at run time
    }
    $mode = 'staged'
    if ($wide -or $script:SawAdd) { $mode = 'everything' }
    elseif ($all) { $mode = 'tracked' }
    [void]$script:Actions.Add(@{ Kind = 'commit'; Dir = $Dir; Mode = $mode; Remote = ''; Refs = @() })
}

# `git push`: work out the remote and the refs.
function Add-PushAction([string]$Dir, [string[]]$Arguments) {
    $remote = ''
    $refs = New-Object System.Collections.ArrayList
    $all = $false
    $delete = $false
    $seen = $false
    $i = 0
    $count = $Arguments.Count
    while ($i -lt $count) {
        $arg = $Arguments[$i]
        $i++
        if (@('--all', '--branches', '--mirror', '--tags') -ccontains $arg) { $all = $true; continue }
        if (@('--delete', '-d') -ccontains $arg) { $delete = $true; continue }
        if ($arg.StartsWith('--repo=')) { $remote = $arg.Substring(7); continue }
        if ($arg -ceq '--repo') {
            if ($i -lt $count) { $remote = $Arguments[$i]; $i++ }
            continue
        }
        if (@('--push-option', '-o', '--receive-pack', '--exec') -ccontains $arg) { $i++; continue }
        if ($arg.StartsWith('-')) { continue }
        if (-not $seen -and $remote -ceq '') {
            $remote = $arg
            $seen = $true
        }
        else {
            [void]$refs.Add($arg)
        }
    }
    if ($delete) { return } # a delete sends no content
    $mode = 'refs'
    if ($all) { $mode = 'all' }
    [void]$script:Actions.Add(@{ Kind = 'push'; Dir = $Dir; Mode = $mode; Remote = $remote; Refs = @($refs) })
}

function Read-GitCommand([string[]]$Arguments) {
    $dir = $script:CurDir
    $i = 0
    $count = $Arguments.Count
    while ($i -lt $count) {
        $arg = $Arguments[$i]
        if ($arg -ceq '-C') {
            $target = '.'
            if ($i + 1 -lt $count) { $target = $Arguments[$i + 1] }
            $dir = Get-UpdatedDir $dir $target
            $i += 2
        }
        elseif (@('-c', '--config-env', '--namespace') -ccontains $arg) { $i += 2 }
        elseif (@('--git-dir', '--work-tree') -ccontains $arg) { $dir = '?'; $i += 2 }
        elseif ($arg.StartsWith('--git-dir=') -or $arg.StartsWith('--work-tree=')) { $dir = '?'; $i++ }
        elseif ($arg.StartsWith('-')) { $i++ }
        else { break }
    }
    if ($i -ge $count) { return }
    $sub = $Arguments[$i]
    $rest = @()
    if ($i + 1 -lt $count) { $rest = @($Arguments[($i + 1)..($count - 1)]) }
    if ($sub -ceq 'add' -or $sub -ceq 'stage') { $script:SawAdd = $true }
    elseif ($sub -ceq 'commit') { Add-CommitAction $dir $rest }
    elseif ($sub -ceq 'push') { Add-PushAction $dir $rest }
}

function Read-Segment([string[]]$Words) {
    $i = 0
    $count = $Words.Count
    # Skip what can sit in front of the real command.
    while ($i -lt $count) {
        $word = $Words[$i]
        if ($word -cmatch '^[A-Za-z_][A-Za-z0-9_]*=') { $i++; continue }
        if (@('then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time', 'command', 'builtin', 'noglob',
                'nohup', 'exec', 'sudo', 'env', 'nice', 'stdbuf', 'timeout', 'xargs') -ccontains $word) {
            $i++
            while ($i -lt $count -and ($Words[$i].StartsWith('-') -or $Words[$i] -match '^[0-9]')) { $i++ }
            continue
        }
        break
    }
    if ($i -ge $count) { return }

    $name = ($Words[$i] -split '[/\\]')[-1].ToLowerInvariant()
    $rest = @()
    if ($i + 1 -lt $count) { $rest = @($Words[($i + 1)..($count - 1)]) }

    if (@('git', 'git.exe') -contains $name) {
        Read-GitCommand $rest
    }
    elseif (@('cd', 'pushd', 'chdir', 'set-location', 'sl', 'push-location') -contains $name) {
        $target = '~'
        foreach ($arg in $rest) {
            if ($arg -ceq '-' -or -not $arg.StartsWith('-')) { $target = $arg; break }
        }
        $script:CurDir = Get-UpdatedDir $script:CurDir $target
    }
    elseif (@('bash', 'bash.exe', 'sh', 'sh.exe', 'zsh', 'dash', 'ksh') -contains $name) {
        # `bash -c "..."`: the code is one argument, and a shell will run it.
        for ($k = 0; $k -lt $rest.Count; $k++) {
            $arg = $rest[$k]
            if ($arg.StartsWith('--')) { continue }
            if ($arg -cmatch '^-[A-Za-z]*c[A-Za-z]*$') {
                if ($k + 1 -lt $rest.Count) { Read-ShellText $rest[$k + 1] 'bash' }
                return
            }
            if ($arg.StartsWith('-')) { continue }
            return # a script file: its content is not visible here
        }
    }
    elseif (@('pwsh', 'pwsh.exe', 'powershell', 'powershell.exe') -contains $name) {
        for ($k = 0; $k -lt $rest.Count; $k++) {
            if ($rest[$k] -match '^[-/](c|co.*)$') {
                if ($k + 1 -lt $rest.Count) { Read-ShellText ($rest[($k + 1)..($rest.Count - 1)] -join ' ') 'ps' }
                return
            }
        }
    }
    elseif (@('cmd', 'cmd.exe') -contains $name) {
        for ($k = 0; $k -lt $rest.Count; $k++) {
            if ($rest[$k] -match '^/[ck]$') {
                if ($k + 1 -lt $rest.Count) { Read-ShellText ($rest[($k + 1)..($rest.Count - 1)] -join ' ') 'ps' }
                return
            }
        }
    }
    elseif (@('eval', 'iex', 'invoke-expression') -contains $name) {
        Read-ShellText ($rest -join ' ') $script:ReadMode
    }
}

function Complete-Word($State) {
    if ($State.Has) {
        if ($State.Drop) { $State.Drop = $false }
        else { [void]$State.Words.Add($State.Word.ToString()) }
        [void]$State.Word.Clear()
        $State.Has = $false
    }
}

function Complete-Segment($State) {
    Complete-Word $State
    $State.Drop = $false
    if ($State.Words.Count -gt 0) {
        $words = [string[]]$State.Words.ToArray()
        $State.Words.Clear()
        Read-Segment $words
    }
}

function Skip-Heredocs {
    foreach ($marker in @($script:Heredocs)) {
        while ($script:Pos -lt $script:Len) {
            $end = $script:Text.IndexOf("`n", $script:Pos)
            if ($end -lt 0) { $end = $script:Len }
            $line = $script:Text.Substring($script:Pos, $end - $script:Pos)
            $script:Pos = $end + 1
            if ($line.TrimEnd("`r").TrimStart("`t") -ceq $marker) { break } # `<<-` allows leading tabs
        }
    }
    $script:Heredocs.Clear()
}

function Read-HeredocMarker {
    $marker = New-Object System.Text.StringBuilder
    $script:Pos += 2
    if ($script:Pos -lt $script:Len -and $script:Text[$script:Pos] -ceq '-') { $script:Pos++ }
    while ($script:Pos -lt $script:Len -and " `t".IndexOf($script:Text[$script:Pos]) -ge 0) { $script:Pos++ }
    while ($script:Pos -lt $script:Len) {
        $c = [string]$script:Text[$script:Pos]
        if ("'`"\".Contains($c)) { $script:Pos++; continue }
        if (" `t`n`r;&|<>()".Contains($c)) { break }
        [void]$marker.Append($c)
        $script:Pos++
    }
    if ($marker.Length -gt 0) { [void]$script:Heredocs.Add($marker.ToString()) }
}

# A PowerShell here-string: @' ... '@ or @" ... "@ with the closer at line start.
function Skip-HereString {
    $quote = [string]$script:Text[$script:Pos + 1]
    $end = $script:Text.IndexOf("`n" + $quote + '@', $script:Pos + 2, [System.StringComparison]::Ordinal)
    if ($end -lt 0) { $script:Pos = $script:Len }
    else { $script:Pos = $end + 3 }
}

function Read-SingleQuoted($State) {
    $script:Pos++
    $end = $script:Text.IndexOf("'", $script:Pos)
    if ($end -lt 0) { $end = $script:Len }
    [void]$State.Word.Append($script:Text.Substring($script:Pos, $end - $script:Pos))
    $State.Has = $true
    $script:Pos = $end + 1
}

function Read-DoubleQuoted($State) {
    $script:Pos++
    $State.Has = $true
    while ($script:Pos -lt $script:Len) {
        $c = [string]$script:Text[$script:Pos]
        if ($c -ceq '"') {
            $script:Pos++
            return
        }
        if ($c -ceq $script:Esc) {
            $n = ''
            if ($script:Pos + 1 -lt $script:Len) { $n = [string]$script:Text[$script:Pos + 1] }
            if ($script:ReadMode -ceq 'bash' -and -not ($n -ne '' -and "`"\`$``".Contains($n))) {
                [void]$State.Word.Append($c)
            }
            [void]$State.Word.Append($n)
            $script:Pos += 2
            continue
        }
        if ($c -ceq '$' -and $script:Pos + 1 -lt $script:Len -and $script:Text[$script:Pos + 1] -ceq '(') {
            $script:Pos += 2
            [void]$State.Word.Append('$')
            Read-Subshell ')'
            continue
        }
        if ($c -ceq '`') {
            $script:Pos++
            [void]$State.Word.Append('$')
            Read-Subshell '`'
            continue
        }
        [void]$State.Word.Append($c)
        $script:Pos++
    }
}

function Read-Subshell([string]$Closer) {
    $saved = $script:CurDir
    Read-Until $Closer
    $script:CurDir = $saved
}

# Reads commands from the current position up to the closer, or to the end.
function Read-Until([string]$Closer) {
    $state = @{ Word = (New-Object System.Text.StringBuilder); Has = $false; Drop = $false
        Words = (New-Object System.Collections.ArrayList)
    }
    $script:Depth++
    if ($script:Depth -gt 16) {
        $script:GaveUp = $true
        $script:Pos = $script:Len
        $script:Depth--
        return
    }

    while ($script:Pos -lt $script:Len) {
        $c = [string]$script:Text[$script:Pos]
        $n = ''
        if ($script:Pos + 1 -lt $script:Len) { $n = [string]$script:Text[$script:Pos + 1] }

        if ($c -ceq "`n") {
            Complete-Segment $state
            $script:Pos++
            if ($script:Heredocs.Count -gt 0) { Skip-Heredocs }
            continue
        }
        if ($c -ceq ' ' -or $c -ceq "`t" -or $c -ceq "`r") {
            Complete-Word $state
            $script:Pos++
            continue
        }
        if ($c -ceq $script:Esc) {
            if ($n -ceq "`n") {
                $script:Pos += 2 # a continued line
            }
            else {
                [void]$state.Word.Append($n)
                $state.Has = $true
                $script:Pos += 2
            }
            continue
        }

        switch -CaseSensitive ($c) {
            '#' {
                if ($state.Has) {
                    [void]$state.Word.Append($c)
                    $script:Pos++
                }
                else {
                    $end = $script:Text.IndexOf("`n", $script:Pos)
                    if ($end -lt 0) { $end = $script:Len }
                    $script:Pos = $end
                }
                break
            }
            "'" { Read-SingleQuoted $state; break }
            '"' { Read-DoubleQuoted $state; break }
            '$' {
                if ($n -ceq '(') {
                    $script:Pos += 2
                    [void]$state.Word.Append('$')
                    $state.Has = $true
                    Read-Subshell ')'
                }
                elseif ($n -ceq '{') {
                    $end = $script:Text.IndexOf('}', $script:Pos)
                    if ($end -lt 0) { $end = $script:Len - 1 }
                    [void]$state.Word.Append($script:Text.Substring($script:Pos, $end - $script:Pos + 1))
                    $state.Has = $true
                    $script:Pos = $end + 1
                }
                else {
                    [void]$state.Word.Append($c)
                    $state.Has = $true
                    $script:Pos++
                }
                break
            }
            '@' {
                $third = ''
                if ($script:Pos + 2 -lt $script:Len) { $third = [string]$script:Text[$script:Pos + 2] }
                if ($script:ReadMode -ceq 'ps' -and ($n -ceq "'" -or $n -ceq '"') -and ($third -ceq "`n" -or $third -ceq "`r")) {
                    Skip-HereString
                    [void]$state.Word.Append('@')
                }
                else {
                    [void]$state.Word.Append($c)
                    $script:Pos++
                }
                $state.Has = $true
                break
            }
            '`' {
                if ($Closer -ceq '`') {
                    Complete-Segment $state
                    $script:Pos++
                    $script:Depth--
                    return
                }
                $script:Pos++
                [void]$state.Word.Append('$')
                $state.Has = $true
                Read-Subshell '`'
                break
            }
            { $_ -ceq '<' -or $_ -ceq '>' } {
                if ($c -ceq '<' -and $n -ceq '<') {
                    Complete-Word $state
                    if ($script:Pos + 2 -lt $script:Len -and $script:Text[$script:Pos + 2] -ceq '<') {
                        $script:Pos += 3 # a here-string: the next word is data
                        $state.Drop = $true
                    }
                    else {
                        Read-HeredocMarker
                    }
                }
                else {
                    # A number just before the operator is a file descriptor.
                    if ($state.Word.ToString() -match '^[0-9]+$') {
                        [void]$state.Word.Clear()
                        $state.Has = $false
                    }
                    Complete-Word $state
                    $script:Pos++
                    while ($script:Pos -lt $script:Len -and '><&|'.IndexOf($script:Text[$script:Pos]) -ge 0) { $script:Pos++ }
                    $state.Drop = $true
                }
                break
            }
            '&' {
                if ($n -ceq '>') {
                    Complete-Word $state
                    $script:Pos += 2
                    if ($script:Pos -lt $script:Len -and $script:Text[$script:Pos] -ceq '>') { $script:Pos++ }
                    $state.Drop = $true
                }
                else {
                    Complete-Segment $state
                    $script:Pos++
                }
                break
            }
            ')' {
                Complete-Segment $state
                $script:Pos++
                if ($Closer -ceq ')') {
                    $script:Depth--
                    return
                }
                break
            }
            '(' {
                Complete-Segment $state
                $script:Pos++
                Read-Subshell ')'
                break
            }
            { $_ -ceq ';' -or $_ -ceq '|' } {
                Complete-Segment $state
                $script:Pos++
                break
            }
            { $_ -ceq '{' -or $_ -ceq '}' } {
                if ($script:ReadMode -ceq 'ps' -or -not $state.Has) { Complete-Segment $state }
                else { [void]$state.Word.Append($c) }
                $script:Pos++
                break
            }
            default {
                [void]$state.Word.Append($c)
                $state.Has = $true
                $script:Pos++
            }
        }
    }
    Complete-Segment $state
    $script:Depth--
}

# Reads one string of shell code. The reader state is saved, so a string found
# inside another string has its own position and returns cleanly.
function Read-ShellText([string]$Code, [string]$Mode) {
    $saved = @{ Text = $script:Text; Len = $script:Len; Pos = $script:Pos; Esc = $script:Esc
        ReadMode = $script:ReadMode; Heredocs = $script:Heredocs
    }
    $script:Text = $Code
    $script:Len = $Code.Length
    $script:Pos = 0
    $script:ReadMode = $Mode
    $script:Heredocs = New-Object System.Collections.ArrayList
    if ($Mode -ceq 'ps') { $script:Esc = '`' } else { $script:Esc = '\' }
    Read-Until ''
    $script:Text = $saved.Text
    $script:Len = $saved.Len
    $script:Pos = $saved.Pos
    $script:Esc = $saved.Esc
    $script:ReadMode = $saved.ReadMode
    $script:Heredocs = $saved.Heredocs
}

# ---------------------------------------------------------------- scan

$script:Findings = New-Object System.Collections.ArrayList
$script:Problems = New-Object System.Collections.ArrayList

function Add-Problem([string]$Text) {
    if (-not $script:Problems.Contains($Text)) { [void]$script:Problems.Add($Text) }
}

# Runs Gitleaks. Label names what is being scanned, for findings that have no
# file. --redact is here so that no call can leave it out.
function Invoke-GitleaksScan {
    param([string]$Label, [string[]]$ScanArguments, [hashtable]$Environment, [string]$InputText, [string]$Directory)
    $arguments = @($ScanArguments) + @('--redact', '--no-banner', '--no-color', '--log-level', 'error',
        '--exit-code', [string]$LeakExit, '--timeout', [string]$script:Timeout,
        '--report-format', 'json', '--report-path', '-')
    $result = Invoke-Native -File $script:Gitleaks -Arguments $arguments -Environment $Environment `
        -InputText $InputText -Directory $Directory

    if ($result.ExitCode -eq $LeakExit) {
        $added = 0
        try {
            # Only these fields are read, never Secret or Match.
            foreach ($finding in @($result.Stdout | ConvertFrom-Json)) {
                $where = $Label
                if (-not [string]::IsNullOrEmpty($finding.File)) { $where = "$($finding.File):$($finding.StartLine)" }
                $line = "$($finding.RuleID) in $where"
                if (-not [string]::IsNullOrEmpty($finding.Commit)) {
                    $short = ([string]$finding.Commit).Substring(0, [Math]::Min(8, ([string]$finding.Commit).Length))
                    $line += " (commit $short)"
                }
                [void]$script:Findings.Add($line)
                $added++
            }
        }
        catch { $added = 0 }
        # A leak exit code still means a leak, even if the report could not be read.
        if ($added -eq 0) { [void]$script:Findings.Add("a finding in $Label") }
        return
    }
    if ($result.ExitCode -ne 0) {
        Add-Problem "Gitleaks stopped with an error while scanning $Label."
        return
    }
    # Measured: when the git call inside Gitleaks fails, Gitleaks still exits 0
    # with no findings. Only stderr shows that nothing was scanned.
    foreach ($line in ($result.Stderr -split "`r?`n")) {
        if ($line.Contains('[git] ') -and $line -notmatch '\[git\] (warning|hint):') {
            Add-Problem "git failed inside Gitleaks while scanning $Label."
            return
        }
    }
}

function Invoke-Git([string]$Repo, [string[]]$Arguments, [hashtable]$Environment) {
    return Invoke-Native -File $script:Git -Arguments (@('-C', $Repo) + @($Arguments)) -Environment $Environment
}

function Get-GitPath([string]$Repo, [string]$Name) {
    $path = (Invoke-Git $Repo @('rev-parse', '--git-path', $Name)).Stdout.Trim()
    if (-not [System.IO.Path]::IsPathRooted($path)) { $path = Join-Path $Repo $path }
    return $path
}

# `git add . && git commit` is seen before `git add` has run, so the index does
# not hold what the commit will take. Build that index in a temporary folder and
# scan it. The real index and object store are not touched.
function Invoke-TempIndexScan([string]$Repo, [string]$Mode) {
    $flag = '-A'
    if ($Mode -ceq 'tracked') { $flag = '-u' }
    $index = Get-GitPath $Repo 'index'
    $objects = Get-GitPath $Repo 'objects'
    $tempIndex = Join-Path $script:Work 'index'
    $tempObjects = Join-Path $script:Work 'objects'
    if (Test-Path -LiteralPath $tempObjects) { Remove-Item -LiteralPath $tempObjects -Recurse -Force }
    if (Test-Path -LiteralPath $tempIndex) { Remove-Item -LiteralPath $tempIndex -Force }
    [void](New-Item -ItemType Directory -Path $tempObjects)
    if (Test-Path -LiteralPath $index) { Copy-Item -LiteralPath $index -Destination $tempIndex }
    $environment = @{
        GIT_INDEX_FILE                   = $tempIndex
        GIT_OBJECT_DIRECTORY             = $tempObjects
        GIT_ALTERNATE_OBJECT_DIRECTORIES = $objects
    }
    $added = Invoke-Git $Repo @('add', $flag) $environment
    if ($added.ExitCode -ne 0) {
        Add-Problem 'git could not simulate this commit.'
        return
    }
    Invoke-GitleaksScan -Label 'the files this commit would add' -ScanArguments @('git', '--pre-commit', '--staged', $Repo) -Environment $environment
}

function Invoke-CommitScan([string]$Repo, [string]$Mode) {
    if ($Mode -ceq 'staged') {
        Invoke-GitleaksScan -Label 'the staged changes' -ScanArguments @('git', '--pre-commit', '--staged', $Repo)
    }
    else {
        Invoke-TempIndexScan $Repo $Mode
    }
}

function Invoke-PushScan([string]$Repo, [string]$Mode, [string]$Remote, [string[]]$Refs) {
    # Nothing has been committed yet, so nothing can go out.
    if ((Invoke-Git $Repo @('rev-parse', '--verify', '-q', 'HEAD')).ExitCode -ne 0) { return }

    $revs = New-Object System.Collections.ArrayList
    $deletes = $false
    $scanAll = ($Mode -ceq 'all')
    if (-not $scanAll) {
        foreach ($item in @($Refs)) {
            $ref = ([string]$item).TrimStart('+')
            if ($ref.StartsWith(':')) { $deletes = $true; continue }
            $source = ($ref -split ':')[0]
            # This text goes into a Gitleaks argument, so it must be a plain ref
            # name. Anything else, or a ref that is not there, scans every local
            # branch.
            $plain = ($source -cmatch '^[A-Za-z0-9._/@^~-]+$') -and -not $source.StartsWith('-')
            if ($plain -and (Invoke-Git $Repo @('rev-parse', '--verify', '-q', "$source^{commit}")).ExitCode -eq 0) {
                [void]$revs.Add($source)
            }
            else {
                $scanAll = $true
                break
            }
        }
    }
    if ($scanAll) {
        $revs = @('--branches', '--tags')
    }
    elseif ($revs.Count -eq 0) {
        if ($deletes) { return }
        $revs = @('HEAD')
    }

    $exclude = '--remotes'
    if ($Remote -cmatch '^[A-Za-z0-9._-]+$' -and (Invoke-Git $Repo @('remote', 'get-url', $Remote)).ExitCode -eq 0) {
        $exclude = "--remotes=$Remote"
    }
    # -m shows the changes inside merge commits. Without it Gitleaks misses a
    # secret that was added while resolving a merge (measured).
    $logOptions = '-m ' + (@($revs) -join ' ') + " --not $exclude"
    Invoke-GitleaksScan -Label 'the commits going out' -ScanArguments @('git', "--log-opts=$logOptions", $Repo)
    # Gitleaks reads file changes, not commit messages (measured).
    $messages = (Invoke-Git $Repo (@('log', '--format=%B') + @($revs) + @('--not', $exclude))).Stdout
    if ($messages.Trim()) {
        Invoke-GitleaksScan -Label 'a commit message' -ScanArguments @('stdin') -InputText $messages -Directory $Repo
    }
}

function Invoke-AllScans([string]$CommandText) {
    $done = @{}
    $scanDir = $null
    foreach ($action in $script:Actions) {
        $repo = ''
        if ($action.Dir -cne '?') {
            $top = Invoke-Git $action.Dir @('rev-parse', '--show-toplevel')
            if ($top.ExitCode -eq 0) { $repo = $top.Stdout.Trim() }
        }
        if (-not $repo) {
            Add-Problem 'it was not possible to tell which git repository this command works in.'
            continue
        }
        $scanDir = $repo
        $key = "$($action.Kind)|$repo|$($action.Mode)|$($action.Remote)|$($action.Refs -join ' ')"
        if ($done.ContainsKey($key)) { continue }
        $done[$key] = $true
        if ($action.Kind -ceq 'commit') { Invoke-CommitScan $repo $action.Mode }
        else { Invoke-PushScan $repo $action.Mode $action.Remote $action.Refs }
    }
    # The command text goes out too: a commit message written with -m, or a key
    # in a remote URL. Run from the repository so that its Gitleaks settings apply.
    Invoke-GitleaksScan -Label 'the command text' -ScanArguments @('stdin') -InputText $CommandText -Directory $scanDir
}

# ---------------------------------------------------------------- main

function Invoke-Main {
    # Read stdin as UTF-8 bytes: the console code page would damage a non-ASCII
    # path or message.
    $reader = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), $script:Utf8)
    $inputText = $reader.ReadToEnd()

    try { $hook = $inputText | ConvertFrom-Json }
    catch { Stop-CannotCheck 'the hook input was not a JSON object.' }
    if ($hook -isnot [System.Management.Automation.PSCustomObject]) {
        Stop-CannotCheck 'the hook input was not a JSON object.'
    }

    $tool = [string]$hook.tool_name
    if ($tool -ceq 'Bash') { $mode = 'bash' }
    elseif ($tool -ceq 'PowerShell') { $mode = 'ps' }
    else { exit 0 }

    $command = ''
    if ($hook.tool_input -is [System.Management.Automation.PSCustomObject] -and $hook.tool_input.command -is [string]) {
        $command = $hook.tool_input.command
    }
    # A cheap test first: most shell commands have nothing to do with git.
    if ($command -notmatch 'git[\s\S]*(commit|push)') { exit 0 }

    $script:CurDir = [string]$hook.cwd
    if (-not $script:CurDir) { $script:CurDir = (Get-Location).Path }

    Read-ShellText $command $mode

    if ($script:Actions.Count -eq 0) {
        if ($script:GaveUp) { Stop-CannotCheck 'the command was nested too deeply to read.' }
        exit 0
    }

    $script:Gitleaks = $env:GITLEAKS_HOOK_BIN
    if (-not $script:Gitleaks) { $script:Gitleaks = 'gitleaks' }
    if (-not (Test-Path -LiteralPath $script:Gitleaks -PathType Leaf)) {
        $script:Gitleaks = Find-Program $script:Gitleaks
    }
    if (-not $script:Gitleaks) {
        Stop-CannotCheck 'Gitleaks was not found. Install it from https://github.com/gitleaks/gitleaks or set GITLEAKS_HOOK_BIN.'
    }
    $script:Git = Find-Program 'git'
    if (-not $script:Git) { Stop-CannotCheck 'git was not found.' }

    $script:Work = Join-Path ([System.IO.Path]::GetTempPath()) ('gitleaks-guard.' + [Guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $script:Work)
    try {
        Invoke-AllScans $command
    }
    finally {
        Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($script:GaveUp) { Add-Problem 'the command was nested too deeply to read in full.' }

    if ($script:Findings.Count -gt 0) {
        $unique = @($script:Findings | Sort-Object -Unique)
        $list = (@($unique | Select-Object -First 20) -join "`n")
        $more = ''
        if ($unique.Count -gt 20) { $more = "`n... and $($unique.Count - 20) more." }
        Send-Deny ("Gitleaks found $($unique.Count) possible secret(s) in what this command would send out. The command was not run.`n" +
            "$list$more`n" +
            'Take the secret out and read it from a setting or environment variable instead. If it is a real key, treat it as exposed and replace it. ' +
            'Do not try another way to run this command. If this is a false alarm, tell the user: the user decides whether to add it to .gitleaksignore.')
        exit 0
    }
    if ($script:Problems.Count -gt 0) {
        Stop-CannotCheck ($script:Problems -join ' ')
    }
    exit 0
}

try {
    Invoke-Main
}
catch {
    # The error text is left out on purpose: it could quote the command.
    Stop-CannotCheck 'the hook itself failed with an unexpected error.'
}
