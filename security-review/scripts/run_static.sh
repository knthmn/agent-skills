#!/bin/bash
# Run the fixed static tool set for a security review.
#   run_static.sh <review-dir>/review.json
# Reads repo, reviewDir, commit and branches from review.json. Exports every ref at its recorded commit
# into exports/ (reused when the stamp matches) and writes results to static/. Nothing is written in the
# repository. Language-neutral tools always run; ecosystem tools run when their manifest exists.
# static/status.txt gets one line per run: "<tool> <target> exit <code>" or "<tool> <target> missing".
set -u
CFG=${1:?usage: run_static.sh <review.json>}
eval "$(python3 - "$CFG" <<'PY'
import json, shlex, sys
c = json.load(open(sys.argv[1]))
print(f"REPO={shlex.quote(c['repo'])}; R={shlex.quote(c['reviewDir'])}; MAIN={shlex.quote(c['mainBranch'])}; COMMIT={shlex.quote(c['commit'])}")
print("BRANCHES=(" + " ".join(shlex.quote(b["name"]) for b in c.get("branches", [])) + ")")
print("BCOMMITS=(" + " ".join(shlex.quote(b["commit"]) for b in c.get("branches", [])) + ")")
PY
)"
O=$R/static
rm -rf "$O"/semgrep "$O"/gitleaks "$O"/trufflehog "$O"/osv "$O"/audit "$O"/bearer
mkdir -p "$O"/{semgrep,gitleaks,trufflehog,osv,audit,bearer} "$R/exports"
: > "$O/status.txt"
status() { echo "$1 exit $2" >> "$O/status.txt"; }
have() { command -v "$1" >/dev/null 2>&1 || { echo "$1 $2 missing" >> "$O/status.txt"; return 1; }; }

SEMGREP_COMMON="p/default p/owasp-top-ten p/cwe-top-25 p/secrets p/xss p/sql-injection p/jwt p/command-injection p/insecure-transport p/dockerfile p/gitlab p/github-actions"
SEMGREP_JS="p/typescript p/javascript p/react p/nodejs"
SEMGREP_PY="p/python p/django p/flask"
SEMGREP_GO="p/golang"
SEMGREP_JAVA="p/java"
SEMGREP_RUBY="p/ruby"

{
  echo "semgrep $(semgrep --version 2>/dev/null || echo missing)"
  echo "gitleaks $(gitleaks version 2>/dev/null || echo missing)"
  trufflehog --version 2>&1 | head -1 || echo "trufflehog missing"
  osv-scanner --version 2>/dev/null | head -1 || echo "osv-scanner missing"
  bearer version 2>&1 | head -1 || echo "bearer missing"
  command -v pnpm >/dev/null && echo "pnpm $(pnpm --version)"
  command -v npm >/dev/null && echo "npm $(npm --version)"
} > "$O/versions.txt"

export_ref() {
  local name=$1 commit=$2 dir stamp full
  name=$(echo "$name" | tr '/' '-')
  dir="$R/exports/$name"; stamp="$R/exports/.$name.commit"
  full=$(git -C "$REPO" rev-parse "$commit")
  if [ ! -d "$dir" ] || [ "$(cat "$stamp" 2>/dev/null)" != "$full" ]; then
    rm -rf "$dir" && mkdir -p "$dir"
    git -C "$REPO" archive "$full" | tar -x -C "$dir"
    echo "$full" > "$stamp"
  fi
  echo "$name"
}

any_file() {
  local dir=$1; shift
  for pattern in "$@"; do
    for f in "$dir"/$pattern; do [ -e "$f" ] && return 0; done
  done
  return 1
}

semgrep_configs() {
  local dir=$1 cfg="" c
  for c in $SEMGREP_COMMON; do cfg="$cfg --config $c"; done
  if any_file "$dir" package.json 'packages/*/package.json' 'apps/*/package.json'; then for c in $SEMGREP_JS; do cfg="$cfg --config $c"; done; fi
  if any_file "$dir" pyproject.toml setup.py 'requirements*.txt'; then for c in $SEMGREP_PY; do cfg="$cfg --config $c"; done; fi
  if any_file "$dir" go.mod; then for c in $SEMGREP_GO; do cfg="$cfg --config $c"; done; fi
  if any_file "$dir" pom.xml build.gradle build.gradle.kts; then for c in $SEMGREP_JAVA; do cfg="$cfg --config $c"; done; fi
  if any_file "$dir" Gemfile; then for c in $SEMGREP_RUBY; do cfg="$cfg --config $c"; done; fi
  echo "$cfg"
}

scan_export() {
  local name=$1 dir="$R/exports/$1" found=0 rel lock f
  if have semgrep "$name"; then
    (cd "$dir" && semgrep scan $(semgrep_configs "$dir") --metrics=off --no-git-ignore \
       --exclude 'pnpm-lock.yaml' --exclude 'package-lock.json' --exclude 'yarn.lock' \
       --json --output "$O/semgrep/$name.json" --text-output "$O/semgrep/$name.txt" . > "$O/semgrep/$name.log" 2>&1)
    status "semgrep $name" $?
  fi
  if have osv-scanner "$name"; then
    for lock in pnpm-lock.yaml package-lock.json yarn.lock poetry.lock uv.lock requirements.txt go.sum Cargo.lock Gemfile.lock composer.lock pom.xml; do
      while IFS= read -r f; do
        [ -z "$f" ] && continue
        found=1
        rel=$(echo "${f#$dir/}" | tr '/' '_')
        osv-scanner scan source --lockfile "$f" --format json --output-file "$O/osv/$name--$rel.json" > /dev/null 2>&1
        status "osv $name $rel" $?
      done < <(find "$dir" -name "$lock" -not -path '*/node_modules/*')
    done
    [ $found = 0 ] && echo "osv $name none (no lockfile)" >> "$O/status.txt"
  fi
}

MAIN_NAME=$(export_ref "$MAIN" "$COMMIT")
scan_export "$MAIN_NAME"
i=0
for b in ${BRANCHES[@]+"${BRANCHES[@]}"}; do
  scan_export "$(export_ref "$b" "${BCOMMITS[$i]}")"
  i=$((i + 1))
done

if have gitleaks history; then
  (cd "$REPO" && gitleaks git --log-opts=--all --redact --no-banner --report-format json --report-path "$O/gitleaks/history-all.json" . > "$O/gitleaks/history-all.log" 2>&1)
  status "gitleaks all-refs" $?
  i=0
  for b in ${BRANCHES[@]+"${BRANCHES[@]}"}; do
    n=$(echo "$b" | tr '/' '-')
    (cd "$REPO" && gitleaks git --log-opts="$COMMIT..${BCOMMITS[$i]}" --redact --no-banner --report-format json --report-path "$O/gitleaks/branch-$n.json" . > "$O/gitleaks/branch-$n.log" 2>&1)
    status "gitleaks $n" $?
    i=$((i + 1))
  done
fi

if have trufflehog history; then
  set -o pipefail
  trufflehog git "file://$REPO" --json --no-update --no-verification 2> "$O/trufflehog/git-all.log" \
    | python3 -c 'import json,sys
for l in sys.stdin:
    d=json.loads(l)
    for k in ("Raw","RawV2","Redacted","SecretParts"): d.pop(k,None)
    print(json.dumps(d))' > "$O/trufflehog/git-all.redacted.jsonl"
  status "trufflehog history" $?
  set +o pipefail
fi

if [ -f "$R/exports/$MAIN_NAME/pnpm-lock.yaml" ] && have pnpm audit; then
  (cd "$R/exports/$MAIN_NAME" && pnpm audit --json > "$O/audit/pnpm-audit.json" 2> "$O/audit/pnpm-audit.log")
  status "pnpm-audit $MAIN_NAME" $?
elif [ -f "$R/exports/$MAIN_NAME/package-lock.json" ] && have npm audit; then
  (cd "$R/exports/$MAIN_NAME" && npm audit --json > "$O/audit/npm-audit.json" 2> "$O/audit/npm-audit.log")
  status "npm-audit $MAIN_NAME" $?
fi

if have bearer "$MAIN_NAME"; then
  # Bearer scans nothing when its target sits inside another repository that ignores it, so scan a copy with its own git init.
  B="$R/exports/_bearer-$MAIN_NAME"
  rm -rf "$B" && cp -R "$R/exports/$MAIN_NAME" "$B"
  (cd "$B" && git init -q && git add -A && git -c user.name=review -c user.email=review@localhost commit -qm export)
  (cd "$B" && bearer scan . --format json --output "$O/bearer/security.json" --quiet --disable-version-check > "$O/bearer/security.log" 2>&1)
  status "bearer security" $?
  (cd "$B" && bearer scan . --report privacy --format json --output "$O/bearer/privacy.json" --quiet --disable-version-check > /dev/null 2>&1)
  status "bearer privacy" $?
fi
echo STATIC_DONE
