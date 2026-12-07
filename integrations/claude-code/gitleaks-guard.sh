#!/usr/bin/env bash
# gitleaks-guard.sh: a Claude Code PreToolUse hook.
#
# It reads the shell command Claude Code is about to run. If the command would
# run `git commit` or `git push`, it scans what would go out with Gitleaks. If a
# secret is found, it denies the command. It never prints a secret.
#
# Input:  the hook JSON on stdin.
# Output: nothing, or one JSON object on stdout. The exit code is always 0.
#
# Settings:
#   --strict or GITLEAKS_HOOK_STRICT=1   block when a scan could not run
#   GITLEAKS_HOOK_BIN                    path to the gitleaks program
#   GITLEAKS_HOOK_TIMEOUT                seconds for each scan (default 60)
#
# Needs bash, git, jq and Gitleaks. It avoids bash 4 features so that the bash
# 3.2 on macOS can run it. Do not use `set -u` here: an empty array is an error
# under it before bash 4.4.

LC_ALL=C

# Gitleaks exits 1 for a leak and also for an error. A code of our own tells the
# two apart, so that a broken scan is never reported as a found secret.
LEAK_EXIT=42

STRICT=0
if [ "${1:-}" = "--strict" ]; then
  STRICT=1
fi
case "$(printf '%s' "${GITLEAKS_HOOK_STRICT:-}" | tr '[:upper:]' '[:lower:]')" in
  1 | true | yes | on) STRICT=1 ;;
esac

TIMEOUT=${GITLEAKS_HOOK_TIMEOUT:-60}
case $TIMEOUT in
  '' | *[!0-9]*) TIMEOUT=60 ;;
esac

# ---------------------------------------------------------------- output

# These two take fixed text only. They work when jq is missing, so nothing they
# print may need JSON escaping.
plain_deny() {
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
}
plain_warn() {
  printf '{"systemMessage":"%s","hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"%s"}}\n' "$1" "$1"
}

# A deny must not be lost, so a failure in jq falls back to fixed text.
emit_deny() {
  jq -n --arg r "$1" '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:$r}}' 2>/dev/null ||
    plain_deny "Gitleaks hook: this command was blocked, but the details could not be written."
}
emit_warn() {
  jq -n --arg m "$1" '{systemMessage:$m,hookSpecificOutput:{hookEventName:"PreToolUse",additionalContext:$m}}' 2>/dev/null ||
    plain_warn "Gitleaks hook: WARNING, this command was NOT scanned for secrets."
}

# The scan could not run. By default warn and let the command through. Strict
# mode denies it. Exits the hook.
cannot_check() {
  if [ "$STRICT" = 1 ]; then
    emit_deny "Gitleaks hook: blocked in strict mode, because the check could not run: $1"
  else
    emit_warn "Gitleaks hook: WARNING, this command was NOT scanned for secrets: $1"
  fi
  exit 0
}

# ---------------------------------------------------------------- read the input

INPUT=$(cat)

if ! command -v jq >/dev/null 2>&1; then
  # Without jq the input cannot be read, so stay quiet unless it looks relevant.
  case $INPUT in
    *git*commit* | *git*push*)
      if [ "$STRICT" = 1 ]; then
        plain_deny "Gitleaks hook: blocked in strict mode, because jq is not installed and the check could not run."
      else
        plain_warn "Gitleaks hook: WARNING, this command was NOT scanned for secrets, because jq is not installed."
      fi
      ;;
  esac
  exit 0
fi

if ! printf '%s' "$INPUT" | jq -e 'type == "object"' >/dev/null 2>&1; then
  cannot_check "the hook input was not a JSON object."
fi

# A native jq on Windows writes CRLF, so carriage returns are removed here.
TOOL=$(printf '%s' "$INPUT" | jq -r '.tool_name // "" | tostring' 2>/dev/null | tr -d '\r')
case $TOOL in
  Bash) MODE=bash ;;
  PowerShell) MODE=ps ;;
  *) exit 0 ;;
esac

COMMAND=$(printf '%s' "$INPUT" | jq -r 'if (.tool_input.command | type) == "string" then .tool_input.command else "" end' 2>/dev/null | tr -d '\r')
START_DIR=$(printf '%s' "$INPUT" | jq -r '.cwd // "" | tostring' 2>/dev/null | tr -d '\r')
if [ -z "$START_DIR" ]; then
  START_DIR=$PWD
fi

# A cheap test first: most shell commands have nothing to do with git.
shopt -s nocasematch
case $COMMAND in
  *git*commit* | *git*push*) ;;
  *) exit 0 ;;
esac
shopt -u nocasematch

# ---------------------------------------------------------------- read the command
#
# A small shell reader. A plain text search cannot tell `git commit` from
# `echo "git commit"`, so this splits the command into words and commands the way
# a shell does. Bash and PowerShell differ in their escape character and in
# here-strings, so MODE selects those. It only needs to find commands, so it
# keeps no exact value for anything that is known only at run time.

P_TEXT=""
P_LEN=0
P_POS=0
P_ESC='\'
P_DEPTH=0
P_GAVE_UP=0
P_HEREDOCS=()
SAW_ADD=0
CUR_DIR=$START_DIR

# The commit and push commands found, as parallel arrays.
ACT_KIND=()
ACT_DIR=()
ACT_MODE=()   # commit: staged, tracked or everything. push: refs or all.
ACT_REMOTE=()
ACT_REFS=()   # push: refspecs, one per line.

add_action() {
  ACT_KIND+=("$1")
  ACT_DIR+=("$2")
  ACT_MODE+=("$3")
  ACT_REMOTE+=("$4")
  ACT_REFS+=("$5")
}

update_dir() {
  case $1 in
    *'$'* | *'`'* | -) CUR_DIR='?' ;; # known only at run time
    '~') CUR_DIR=$HOME ;;
    '~/'* | '~\'*) CUR_DIR=$HOME${1#\~} ;;
    /* | '\'* | [A-Za-z]:*) CUR_DIR=$1 ;;
    *) if [ "$CUR_DIR" != '?' ]; then CUR_DIR=$CUR_DIR/$1; fi ;;
  esac
}

# `git commit`: work out what this commit would take from the working tree.
record_commit() {
  local dir=$1 all=0 wide=0 arg rest ch k
  shift
  while [ $# -gt 0 ]; do
    arg=$1
    shift
    case $arg in
      --)
        if [ $# -gt 0 ]; then wide=1; fi
        break
        ;;
      --all) all=1 ;;
      --include | --only | --interactive | --patch) wide=1 ;;
      --message | --file | --author | --date | --reuse-message | --reedit-message | --fixup | --squash | --template | --trailer | --cleanup | --pathspec-from-file)
        if [ $# -gt 0 ]; then shift; fi
        ;;
      --*) ;;
      -?*)
        # A cluster of short flags such as -am. Flags that take a value end it.
        rest=${arg#-}
        k=0
        while [ "$k" -lt "${#rest}" ]; do
          ch=${rest:k:1}
          k=$((k + 1))
          case $ch in
            a) all=1 ;;
            i | o | p) wide=1 ;;
            m | F | C | c | t)
              if [ "$k" -eq "${#rest}" ] && [ $# -gt 0 ]; then shift; fi
              break
              ;;
            u | S) break ;;
          esac
        done
        ;;
      *) wide=1 ;; # a path, or a value known only at run time
    esac
  done
  if [ "$wide" = 1 ] || [ "$SAW_ADD" = 1 ]; then
    add_action commit "$dir" everything "" ""
  elif [ "$all" = 1 ]; then
    add_action commit "$dir" tracked "" ""
  else
    add_action commit "$dir" staged "" ""
  fi
}

# `git push`: work out the remote and the refs.
record_push() {
  local dir=$1 remote="" refs="" all=0 delete=0 seen=0 arg
  shift
  while [ $# -gt 0 ]; do
    arg=$1
    shift
    case $arg in
      --all | --branches | --mirror | --tags) all=1 ;;
      --delete | -d) delete=1 ;;
      --repo=*) remote=${arg#--repo=} ;;
      --repo)
        if [ $# -gt 0 ]; then remote=$1; shift; fi
        ;;
      --push-option | -o | --receive-pack | --exec)
        if [ $# -gt 0 ]; then shift; fi
        ;;
      -*) ;;
      *)
        if [ "$seen" = 0 ] && [ -z "$remote" ]; then
          remote=$arg
          seen=1
        else
          refs=$refs$arg$'\n'
        fi
        ;;
    esac
  done
  if [ "$delete" = 1 ]; then
    return 0 # a delete sends no content
  fi
  if [ "$all" = 1 ]; then
    add_action push "$dir" all "$remote" ""
  else
    add_action push "$dir" refs "$remote" "$refs"
  fi
}

handle_git() {
  local dir=$CUR_DIR saved_dir sub
  while [ $# -gt 0 ]; do
    case $1 in
      -C)
        saved_dir=$CUR_DIR
        CUR_DIR=$dir
        update_dir "${2:-.}"
        dir=$CUR_DIR
        CUR_DIR=$saved_dir
        shift
        if [ $# -gt 0 ]; then shift; fi
        ;;
      -c | --config-env | --namespace)
        shift
        if [ $# -gt 0 ]; then shift; fi
        ;;
      --git-dir | --work-tree)
        dir='?'
        shift
        if [ $# -gt 0 ]; then shift; fi
        ;;
      --git-dir=* | --work-tree=*)
        dir='?'
        shift
        ;;
      -*) shift ;;
      *) break ;;
    esac
  done
  sub=${1:-}
  if [ $# -gt 0 ]; then shift; fi
  case $sub in
    add | stage) SAW_ADD=1 ;;
    commit) record_commit "$dir" "$@" ;;
    push) record_push "$dir" "$@" ;;
  esac
}

handle_segment() {
  local name kind
  # Skip what can sit in front of the real command.
  while [ $# -gt 0 ]; do
    if [[ $1 =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
      shift
      continue
    fi
    case $1 in
      then | do | else | elif | if | while | until | '!' | time | command | builtin | noglob | nohup | exec | sudo | env | nice | stdbuf | timeout | xargs)
        shift
        while [ $# -gt 0 ]; do
          case $1 in
            -* | [0-9]*) shift ;;
            *) break ;;
          esac
        done
        ;;
      *) break ;;
    esac
  done
  if [ $# -eq 0 ]; then
    return 0
  fi

  name=${1##*/}
  name=${name##*\\}
  shopt -s nocasematch
  case $name in
    git | git.exe) kind=git ;;
    cd | pushd | chdir | set-location | sl | push-location) kind=cd ;;
    bash | bash.exe | sh | sh.exe | zsh | dash | ksh) kind=shell ;;
    pwsh | pwsh.exe | powershell | powershell.exe) kind=pwsh ;;
    cmd | cmd.exe) kind=cmd ;;
    eval | iex | invoke-expression) kind=eval ;;
    *) kind="" ;;
  esac
  shopt -u nocasematch
  shift

  case $kind in
    git) handle_git "$@" ;;
    cd)
      while [ $# -gt 0 ]; do
        case $1 in
          -) break ;;
          -*) shift ;;
          *) break ;;
        esac
      done
      update_dir "${1:-~}"
      ;;
    shell)
      # `bash -c "..."`: the code is one argument, and a shell will run it.
      while [ $# -gt 0 ]; do
        case $1 in
          --*) shift ;;
          -*c*)
            shift
            parse_string "${1:-}" bash
            return 0
            ;;
          -*) shift ;;
          *) return 0 ;; # a script file: its content is not visible here
        esac
      done
      ;;
    pwsh)
      while [ $# -gt 0 ]; do
        shopt -s nocasematch
        case $1 in
          -c | -co* | /c | /co*)
            shopt -u nocasematch
            shift
            parse_string "$*" ps
            return 0
            ;;
        esac
        shopt -u nocasematch
        shift
      done
      ;;
    cmd)
      while [ $# -gt 0 ]; do
        case $1 in
          /c | /C | /k | /K)
            shift
            parse_string "$*" ps
            return 0
            ;;
        esac
        shift
      done
      ;;
    eval) parse_string "$*" "$MODE" ;;
  esac
}

end_word() {
  if [ "$has_word" = 1 ]; then
    if [ "$drop_next" = 1 ]; then
      drop_next=0
    else
      words+=("$word")
    fi
    word=""
    has_word=0
  fi
}

end_segment() {
  end_word
  drop_next=0
  if [ "${#words[@]}" -gt 0 ]; then
    handle_segment "${words[@]}"
  fi
  words=()
}

skip_heredocs() {
  local marker rest line
  for marker in "${P_HEREDOCS[@]}"; do
    while [ "$P_POS" -lt "$P_LEN" ]; do
      rest=${P_TEXT:P_POS}
      line=${rest%%$'\n'*}
      P_POS=$((P_POS + ${#line} + 1))
      line=${line%$'\r'}
      line=${line#"${line%%[!$'\t']*}"} # `<<-` allows leading tabs
      if [ "$line" = "$marker" ]; then
        break
      fi
    done
  done
  P_HEREDOCS=()
}

read_heredoc_marker() {
  local marker="" c
  P_POS=$((P_POS + 2))
  if [ "${P_TEXT:P_POS:1}" = "-" ]; then
    P_POS=$((P_POS + 1))
  fi
  while [ "$P_POS" -lt "$P_LEN" ]; do
    c=${P_TEXT:P_POS:1}
    case $c in
      ' ' | $'\t') P_POS=$((P_POS + 1)) ;;
      *) break ;;
    esac
  done
  while [ "$P_POS" -lt "$P_LEN" ]; do
    c=${P_TEXT:P_POS:1}
    case $c in
      "'" | '"' | '\') P_POS=$((P_POS + 1)) ;;
      ' ' | $'\t' | $'\n' | $'\r' | ';' | '&' | '|' | '<' | '>' | '(' | ')') break ;;
      *)
        marker+=$c
        P_POS=$((P_POS + 1))
        ;;
    esac
  done
  if [ -n "$marker" ]; then
    P_HEREDOCS+=("$marker")
  fi
}

# A PowerShell here-string: @' ... '@ or @" ... "@ with the closer at line start.
skip_here_string() {
  local quote=${P_TEXT:P_POS+1:1} rest body
  rest=${P_TEXT:P_POS+2}
  body=${rest%%$'\n'"$quote"@*}
  P_POS=$((P_POS + 2 + ${#body} + 3))
}

read_single() {
  local rest body
  P_POS=$((P_POS + 1))
  rest=${P_TEXT:P_POS}
  body=${rest%%\'*}
  word+=$body
  has_word=1
  P_POS=$((P_POS + ${#body} + 1))
}

read_double() {
  local c n
  P_POS=$((P_POS + 1))
  has_word=1
  while [ "$P_POS" -lt "$P_LEN" ]; do
    c=${P_TEXT:P_POS:1}
    case $c in
      '"')
        P_POS=$((P_POS + 1))
        return 0
        ;;
      "$P_ESC")
        n=${P_TEXT:P_POS+1:1}
        if [ "$MODE_NOW" = bash ]; then
          case $n in
            '"' | '\' | '$' | '`') word+=$n ;;
            *) word+=$c$n ;;
          esac
        else
          word+=$n
        fi
        P_POS=$((P_POS + 2))
        ;;
      '$')
        if [ "${P_TEXT:P_POS+1:1}" = "(" ]; then
          P_POS=$((P_POS + 2))
          word+='$'
          parse_subshell ')'
        else
          word+=$c
          P_POS=$((P_POS + 1))
        fi
        ;;
      '`')
        P_POS=$((P_POS + 1))
        word+='$'
        parse_subshell '`'
        ;;
      *)
        word+=$c
        P_POS=$((P_POS + 1))
        ;;
    esac
  done
}

parse_subshell() {
  local saved=$CUR_DIR
  parse_until "$1"
  CUR_DIR=$saved
}

# Reads commands from P_POS up to the closer, or to the end of the text.
parse_until() {
  local closer=$1 word="" has_word=0 drop_next=0 c n
  local -a words
  words=()
  P_DEPTH=$((P_DEPTH + 1))
  if [ "$P_DEPTH" -gt 16 ]; then
    P_GAVE_UP=1
    P_POS=$P_LEN
    P_DEPTH=$((P_DEPTH - 1))
    return 0
  fi

  while [ "$P_POS" -lt "$P_LEN" ]; do
    c=${P_TEXT:P_POS:1}
    n=${P_TEXT:P_POS+1:1}
    case $c in
      $'\n')
        end_segment
        P_POS=$((P_POS + 1))
        if [ "${#P_HEREDOCS[@]}" -gt 0 ]; then
          skip_heredocs
        fi
        continue
        ;;
      ' ' | $'\t' | $'\r')
        end_word
        P_POS=$((P_POS + 1))
        continue
        ;;
    esac

    if [ "$c" = "$P_ESC" ]; then
      if [ "$n" = $'\n' ]; then
        P_POS=$((P_POS + 2)) # a continued line
      else
        word+=$n
        has_word=1
        P_POS=$((P_POS + 2))
      fi
      continue
    fi

    case $c in
      '#')
        if [ "$has_word" = 1 ]; then
          word+=$c
          P_POS=$((P_POS + 1))
        else
          while [ "$P_POS" -lt "$P_LEN" ] && [ "${P_TEXT:P_POS:1}" != $'\n' ]; do
            P_POS=$((P_POS + 1))
          done
        fi
        ;;
      "'") read_single ;;
      '"') read_double ;;
      '$')
        if [ "$n" = "(" ]; then
          P_POS=$((P_POS + 2))
          word+='$'
          has_word=1
          parse_subshell ')'
        elif [ "$n" = "{" ]; then
          while [ "$P_POS" -lt "$P_LEN" ] && [ "${P_TEXT:P_POS:1}" != "}" ]; do
            word+=${P_TEXT:P_POS:1}
            P_POS=$((P_POS + 1))
          done
          word+="}"
          has_word=1
          P_POS=$((P_POS + 1))
        else
          word+=$c
          has_word=1
          P_POS=$((P_POS + 1))
        fi
        ;;
      '@')
        if [ "$MODE_NOW" = ps ] && { [ "$n" = "'" ] || [ "$n" = '"' ]; } &&
          { [ "${P_TEXT:P_POS+2:1}" = $'\n' ] || [ "${P_TEXT:P_POS+2:1}" = $'\r' ]; }; then
          skip_here_string
          word+='@'
          has_word=1
        else
          word+=$c
          has_word=1
          P_POS=$((P_POS + 1))
        fi
        ;;
      '`')
        if [ "$closer" = '`' ]; then
          end_segment
          P_POS=$((P_POS + 1))
          P_DEPTH=$((P_DEPTH - 1))
          return 0
        fi
        P_POS=$((P_POS + 1))
        word+='$'
        has_word=1
        parse_subshell '`'
        ;;
      '<' | '>')
        if [ "$c" = "<" ] && [ "$n" = "<" ]; then
          end_word
          if [ "${P_TEXT:P_POS+2:1}" = "<" ]; then
            P_POS=$((P_POS + 3)) # a here-string: the next word is data
            drop_next=1
          else
            read_heredoc_marker
          fi
        else
          # A number just before the operator is a file descriptor.
          case $word in
            '' | *[!0-9]*) ;;
            *)
              word=""
              has_word=0
              ;;
          esac
          end_word
          P_POS=$((P_POS + 1))
          while [ "$P_POS" -lt "$P_LEN" ]; do
            case ${P_TEXT:P_POS:1} in
              '>' | '<' | '&' | '|') P_POS=$((P_POS + 1)) ;;
              *) break ;;
            esac
          done
          drop_next=1
        fi
        ;;
      '&')
        if [ "$n" = ">" ]; then
          end_word
          P_POS=$((P_POS + 2))
          if [ "${P_TEXT:P_POS:1}" = ">" ]; then
            P_POS=$((P_POS + 1))
          fi
          drop_next=1
        else
          end_segment
          P_POS=$((P_POS + 1))
        fi
        ;;
      ')')
        end_segment
        P_POS=$((P_POS + 1))
        if [ "$closer" = ")" ]; then
          P_DEPTH=$((P_DEPTH - 1))
          return 0
        fi
        ;;
      '(')
        end_segment
        P_POS=$((P_POS + 1))
        parse_subshell ')'
        ;;
      ';' | '|')
        end_segment
        P_POS=$((P_POS + 1))
        ;;
      '{' | '}')
        if [ "$MODE_NOW" = ps ] || [ "$has_word" = 0 ]; then
          end_segment
        else
          word+=$c
        fi
        P_POS=$((P_POS + 1))
        ;;
      *)
        word+=$c
        has_word=1
        P_POS=$((P_POS + 1))
        ;;
    esac
  done
  end_segment
  P_DEPTH=$((P_DEPTH - 1))
}

# Reads one string of shell code. `local` shadows the reader state, so a string
# found inside another string has its own position and returns cleanly.
parse_string() {
  local P_TEXT=$1 MODE_NOW=$2 P_POS=0 P_LEN=${#1} P_ESC
  local -a P_HEREDOCS
  P_HEREDOCS=()
  if [ "$MODE_NOW" = ps ]; then
    P_ESC='`'
  else
    P_ESC='\'
  fi
  parse_until ""
}

parse_string "$COMMAND" "$MODE"

if [ "${#ACT_KIND[@]}" -eq 0 ]; then
  if [ "$P_GAVE_UP" = 1 ]; then
    cannot_check "the command was nested too deeply to read."
  fi
  exit 0
fi

# ---------------------------------------------------------------- scan

GITLEAKS=${GITLEAKS_HOOK_BIN:-gitleaks}
if ! command -v "$GITLEAKS" >/dev/null 2>&1; then
  cannot_check "Gitleaks was not found. Install it from https://github.com/gitleaks/gitleaks or set GITLEAKS_HOOK_BIN."
fi
if ! command -v git >/dev/null 2>&1; then
  cannot_check "git was not found."
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/gitleaks-guard.XXXXXX" 2>/dev/null)
if [ -z "$WORK" ] || [ ! -d "$WORK" ]; then
  cannot_check "a temporary folder could not be created."
fi
trap 'rm -rf "$WORK"' EXIT

FINDINGS=""
PROBLEMS=""

add_problem() {
  case $PROBLEMS in
    *"$1"*) ;;
    *) PROBLEMS="$PROBLEMS $1" ;;
  esac
}

# Git for Windows needs a Windows path, and mktemp in Git Bash gives a POSIX one.
native_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    printf '%s' "$1"
  fi
}

# Runs Gitleaks. $1 names what is being scanned, for findings that have no file.
# The caller supplies stdin. --redact is here so that no call can leave it out.
gitleaks_scan() {
  local label=$1 out rc lines
  shift
  out=$("$GITLEAKS" "$@" --redact --no-banner --no-color --log-level error \
    --exit-code "$LEAK_EXIT" --timeout "$TIMEOUT" \
    --report-format json --report-path - 2>"$WORK/stderr")
  rc=$?
  if [ "$rc" = "$LEAK_EXIT" ]; then
    # Only these fields are read, never Secret or Match.
    lines=$(printf '%s' "$out" | jq -r --arg label "$label" '.[] |
      .RuleID + " in " +
      (if (.File // "") == "" then $label else .File + ":" + (.StartLine | tostring) end) +
      (if (.Commit // "") == "" then "" else " (commit " + .Commit[0:8] + ")" end)' 2>/dev/null | tr -d '\r')
    if [ -z "$lines" ]; then
      lines="a finding in $label"
    fi
    FINDINGS=$FINDINGS$lines$'\n'
  elif [ "$rc" != 0 ]; then
    add_problem "Gitleaks stopped with an error while scanning $label."
  elif grep -F '[git] ' "$WORK/stderr" 2>/dev/null | grep -qvE '\[git\] (warning|hint):'; then
    # Measured: when the git call inside Gitleaks fails, Gitleaks still exits 0
    # with no findings. Only stderr shows that nothing was scanned.
    add_problem "git failed inside Gitleaks while scanning $label."
  fi
}

# `git add . && git commit` is seen before `git add` has run, so the index does
# not hold what the commit will take. Build that index in a temporary folder and
# scan it. The real index and object store are not touched.
scan_with_temp_index() {
  local repo=$1 mode=$2 index objects flag=-A
  if [ "$mode" = tracked ]; then
    flag=-u
  fi
  index=$(git -C "$repo" rev-parse --git-path index 2>/dev/null </dev/null)
  objects=$(git -C "$repo" rev-parse --git-path objects 2>/dev/null </dev/null)
  case $index in /* | [A-Za-z]:*) ;; *) index=$repo/$index ;; esac
  case $objects in /* | [A-Za-z]:*) ;; *) objects=$repo/$objects ;; esac
  rm -rf "$WORK/index" "$WORK/objects"
  mkdir "$WORK/objects"
  if [ -f "$index" ]; then
    cp "$index" "$WORK/index"
  fi
  export GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
  GIT_INDEX_FILE=$(native_path "$WORK/index")
  GIT_OBJECT_DIRECTORY=$(native_path "$WORK/objects")
  GIT_ALTERNATE_OBJECT_DIRECTORIES=$objects
  if git -C "$repo" add "$flag" >/dev/null 2>&1 </dev/null; then
    gitleaks_scan "the files this commit would add" git --pre-commit --staged "$repo" </dev/null
  else
    add_problem "git could not simulate this commit."
  fi
  unset GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
}

scan_commit() {
  if [ "$2" = staged ]; then
    gitleaks_scan "the staged changes" git --pre-commit --staged "$1" </dev/null
  else
    scan_with_temp_index "$1" "$2"
  fi
}

scan_push() {
  local repo=$1 mode=$2 remote=$3 refs=$4 revs="" exclude=--remotes ref src deletes=0 messages
  # Nothing has been committed yet, so nothing can go out.
  if ! git -C "$repo" rev-parse --verify -q HEAD >/dev/null 2>&1 </dev/null; then
    return 0
  fi
  if [ "$mode" = all ]; then
    revs="--branches --tags"
  else
    while IFS= read -r ref; do
      if [ -z "$ref" ]; then continue; fi
      ref=${ref#+}
      case $ref in
        :*)
          deletes=1
          continue
          ;;
      esac
      src=${ref%%:*}
      # This text goes into a Gitleaks argument, so it must be a plain ref name.
      # Anything else, or a ref that is not there, scans every local branch.
      if [[ $src =~ ^[A-Za-z0-9._/@^~-]+$ ]] && [[ $src != -* ]] &&
        git -C "$repo" rev-parse --verify -q "$src^{commit}" >/dev/null 2>&1 </dev/null; then
        revs=${revs:+$revs }$src # Gitleaks splits on single spaces, so no extra one
      else
        revs="--branches --tags"
        break
      fi
    done <<EOF
$refs
EOF
    if [ -z "$revs" ]; then
      if [ "$deletes" = 1 ]; then
        return 0
      fi
      revs=HEAD
    fi
  fi
  if [[ $remote =~ ^[A-Za-z0-9._-]+$ ]] && git -C "$repo" remote get-url "$remote" >/dev/null 2>&1 </dev/null; then
    exclude="--remotes=$remote"
  fi
  # -m shows the changes inside merge commits. Without it Gitleaks misses a
  # secret that was added while resolving a merge (measured).
  gitleaks_scan "the commits going out" git "--log-opts=-m $revs --not $exclude" "$repo" </dev/null
  # Gitleaks reads file changes, not commit messages (measured).
  # shellcheck disable=SC2086 # revs holds several checked words on purpose.
  messages=$(git -C "$repo" log --format=%B $revs --not "$exclude" 2>/dev/null </dev/null)
  if [ -n "$messages" ]; then
    gitleaks_scan "a commit message" stdin <<<"$messages"
  fi
}

SCANNED=""
SCAN_DIR=""
i=0
while [ "$i" -lt "${#ACT_KIND[@]}" ]; do
  dir=${ACT_DIR[$i]}
  repo=""
  if [ "$dir" != '?' ]; then
    repo=$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null </dev/null)
  fi
  if [ -z "$repo" ]; then
    add_problem "it was not possible to tell which git repository this command works in."
  else
    SCAN_DIR=$repo
    key="${ACT_KIND[$i]}|$repo|${ACT_MODE[$i]}|${ACT_REMOTE[$i]}|${ACT_REFS[$i]}"
    case $SCANNED in
      *"[$key]"*) ;;
      *)
        SCANNED="$SCANNED[$key]"
        if [ "${ACT_KIND[$i]}" = commit ]; then
          scan_commit "$repo" "${ACT_MODE[$i]}"
        else
          scan_push "$repo" "${ACT_MODE[$i]}" "${ACT_REMOTE[$i]}" "${ACT_REFS[$i]}"
        fi
        ;;
    esac
  fi
  i=$((i + 1))
done

# The command text goes out too: a commit message written with -m, or a key in a
# remote URL. Run from the repository so that its Gitleaks settings apply.
if [ -n "$SCAN_DIR" ]; then
  cd "$SCAN_DIR" 2>/dev/null
fi
gitleaks_scan "the command text" stdin <<<"$COMMAND"

if [ "$P_GAVE_UP" = 1 ]; then
  add_problem "the command was nested too deeply to read in full."
fi

# ---------------------------------------------------------------- decide

if [ -n "$FINDINGS" ]; then
  LIST=$(printf '%s' "$FINDINGS" | sort -u | head -n 20)
  COUNT=$(printf '%s' "$FINDINGS" | sort -u | grep -c .)
  MORE=""
  if [ "$COUNT" -gt 20 ]; then
    MORE=$'\n'"... and $((COUNT - 20)) more."
  fi
  emit_deny "Gitleaks found $COUNT possible secret(s) in what this command would send out. The command was not run.
$LIST$MORE
Take the secret out and read it from a setting or environment variable instead. If it is a real key, treat it as exposed and replace it. Do not try another way to run this command. If this is a false alarm, tell the user: the user decides whether to add it to .gitleaksignore."
  exit 0
fi

if [ -n "$PROBLEMS" ]; then
  cannot_check "${PROBLEMS# }"
fi

exit 0
