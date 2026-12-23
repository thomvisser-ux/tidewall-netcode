#!/usr/bin/env bash
# The ProVerif lane (docs/m2/design/handshake.md §8; PLAN §3.5, K5): builds the pinned
# ProVerif from its source tarball and runs every model of tools/proverif/models.tsv.
#
#   bash tools/ci/proverif.sh                    every model (Linux, or WSL2)
#   bash tools/ci/proverif.sh --only <model>...  the named models
#   bash tools/ci/proverif.sh --check            the static checks only (any OS)
#   bash tools/ci/proverif.sh --emit <dir>       the static checks, then write every
#                                                generated model to <dir> (any OS)
#
# A run passes only if every real query is true, every positive control is false, every
# reachability query is reached, and every spec and residual row matches its recorded
# expectation (models.tsv's header). A query reporting "cannot be proved" never passes.
#
# Supply chain (docs/DEPENDENCIES.md, Tools): the tarball is the official INRIA release,
# pinned by sha256 below, and never committed. It is fetched once into the cache, or seeded
# from PROVERIF_TARBALL (a local copy, digest-checked the same way); a cached copy whose
# digest differs is refused, never replaced. ProVerif is built from it in the cache, with
# the distribution's OCaml (no opam), and never runs outside that cache.
#
# Environment:
#   PROVERIF_CACHE    the cache directory (default $HOME/.cache/netcore-proverif)
#   PROVERIF_TARBALL  a local tarball to seed the cache with, instead of fetching
#   PROVERIF_TIMEOUT  seconds per model (default 3600)
#
# Exit codes (the last line is always the verdict, `proverif: OK ...` or
# `proverif: FAIL <reason>`):
#   0 every result matched          1 a result differed, or ProVerif failed on a model
#   2 usage                         3 a prerequisite is missing or not the pinned version
#   4 the fetch failed              5 the tarball's sha256 is not the pinned one
#   6 the build failed              7 the template or the manifest is malformed
#   8 a model timed out
set -uo pipefail

PV_VERSION=2.05
PV_URL=https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz
PV_SHA256=4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4
PV_TOP=proverif2.05
# The OCaml release the DEPENDENCIES row records (Ubuntu 26.04's `ocaml`, 5.4.0-3ubuntu1).
OCAML_VERSION=5.4.0
APT_HINT='wsl -e sudo apt-get install -y ocaml'

verdict_done=0
verdict() { # rc message...
  local rc=$1
  shift
  verdict_done=1
  if [ "$rc" -eq 0 ]; then echo "proverif: OK $*"; else echo "proverif: FAIL $*"; fi
  exit "$rc"
}
on_exit() {
  local rc=$?
  if [ "$verdict_done" -eq 0 ]; then
    echo "proverif: FAIL unexpected exit rc=$rc"
    exit 1
  fi
}
trap on_exit EXIT

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd) || verdict 2 "cannot find the repo root"
pvdir="$root/tools/proverif"
template="$pvdir/handshake.pvt"
manifest="$pvdir/models.tsv"
genawk="$pvdir/gen.awk"

mode=run
emit_dir=""
only=()
while [ $# -gt 0 ]; do
  case $1 in
    --check) mode=check ;;
    --emit)
      [ $# -ge 2 ] || verdict 2 "usage: --emit needs a directory"
      mode=emit
      emit_dir=$2
      shift
      ;;
    --only)
      shift
      [ $# -ge 1 ] || verdict 2 "usage: --only needs at least one model"
      while [ $# -gt 0 ] && [ "${1#--}" = "$1" ]; do only+=("$1"); shift; done
      continue
      ;;
    *) verdict 2 "usage: proverif.sh [--check | --emit <dir> | --only <model>...]" ;;
  esac
  shift
done

for f in "$template" "$manifest" "$genawk"; do
  [ -f "$f" ] || verdict 7 "missing $f"
done

work=$(mktemp -d "${TMPDIR:-/tmp}/proverif.XXXXXX") || verdict 1 "mktemp failed"
trap 'rc=$?; rm -rf "$work"; (exit $rc); on_exit' EXIT

# ---------------------------------------------------------------------------------------
# The manifest: one model per row, model<TAB>class<TAB>defines<TAB>expectations.

names=()
declare -A m_class m_defines m_expects
while IFS= read -r raw || [ -n "$raw" ]; do
  line=${raw%$'\r'}
  case $line in '' | '#'*) continue ;; esac
  IFS=$'\t' read -r name class defines expects extra <<<"$line"
  [ -n "${name:-}" ] && [ -n "${class:-}" ] && [ -n "${defines:-}" ] && [ -n "${expects:-}" ] && [ -z "${extra:-}" ] \
    || verdict 7 "models.tsv: a row needs exactly 4 tab-separated fields: $line"
  case $name in *[!a-z0-9-]*) verdict 7 "models.tsv: bad model name '$name'" ;; esac
  [ -z "${m_class[$name]:-}" ] || verdict 7 "models.tsv: model $name is listed twice"
  case $class in real | control | spec | residual) ;; *) verdict 7 "models.tsv: $name: unknown class '$class'" ;; esac
  names+=("$name")
  m_class[$name]=$class
  m_defines[$name]=$defines
  m_expects[$name]=$expects
done <"$manifest"
[ "${#names[@]}" -gt 0 ] || verdict 7 "models.tsv lists no model"

# Each tag's query signature: the event names, inj-event and witness names its text names.
# ProVerif reprints a query in its own layout, so results are paired with tags by this
# signature, which must be unique within a model, rather than by position or exact text.
signature() { grep -oE 'inj-event\(|[A-Z][A-Za-z0-9_]*\(|pay_[a-z0-9_]+' <<<"$1" | tr -d '(' | sort -u | paste -sd, -; }

# Generates model $1 into $work/$1.pv and writes $work/$1.tags (tag<TAB>signature per query).
generate() {
  local name=$1 out="$work/$1.pv"
  awk -v defines="${m_defines[$name]}" -f "$genawk" "$template" >"$out" || verdict 7 "gen.awk failed on model $name"
  awk '
    /^\(\*@ [a-z0-9-]+ \*\)$/ { if (cur != "") { bad = 1; exit } cur = $2; text = ""; want = 1; next }
    want == 1 { if ($0 !~ /^query /) { bad = 1; exit } want = 2 }
    want == 2 { text = text " " $0; if ($0 ~ /\.[ \t]*$/) { print cur "\t" text; cur = ""; want = 0 } }
    END { if (bad || cur != "") exit 1 }
  ' "$out" >"$work/$name.qtext" || verdict 7 "model $name: a query tag is not directly followed by one query statement"
  local nq
  nq=$(grep -c '^query ' "$out" || true)
  [ "$nq" -eq "$(wc -l <"$work/$name.qtext")" ] || verdict 7 "model $name: $nq query statements but $(wc -l <"$work/$name.qtext") tagged ones"
  : >"$work/$name.tags"
  local tag text sig
  while IFS=$'\t' read -r tag text; do
    sig=$(signature "$text")
    [ -n "$sig" ] || verdict 7 "model $name: query $tag names no event or witness"
    printf '%s\t%s\n' "$tag" "$sig" >>"$work/$name.tags"
  done <"$work/$name.qtext"
  [ "$(cut -f2 "$work/$name.tags" | sort | uniq -d | wc -l)" -eq 0 ] \
    || verdict 7 "model $name: two queries share a signature: $(cut -f2 "$work/$name.tags" | sort | uniq -d | head -1)"
}

# Static checks: every model generates; its tags are exactly its expectations, in order;
# each expectation fits its class; and every query a real model expects true has a positive
# control that expects it false (§8: every query has a mutated model in which it is false).
real_true=()
control_false=" "
for name in "${names[@]}"; do
  generate "$name"
  got=$(cut -f1 "$work/$name.tags" | paste -sd' ' -)
  want=""
  for e in ${m_expects[$name]}; do
    tag=${e%%=*}
    ex=${e#*=}
    case $ex in true | false | reached | axiom) ;; *) verdict 7 "models.tsv: $name: $tag: unknown expectation '$ex'" ;; esac
    case ${m_class[$name]}:$ex in
      control:false | spec:true | spec:reached | residual:false | real:true | real:reached | real:axiom) ;;
      *) verdict 7 "models.tsv: $name: a ${m_class[$name]} row cannot expect $tag=$ex" ;;
    esac
    case $tag:$ex in
      reach-*:reached) ;;
      reach-*:* | *:reached) verdict 7 "models.tsv: $name: only a reach-* tag is 'reached', and it always is ($tag=$ex)" ;;
      *-residual:axiom) ;;
      *-residual:* | *:axiom) verdict 7 "models.tsv: $name: only a *-residual tag is 'axiom', and it always is ($tag=$ex)" ;;
    esac
    [ "${m_class[$name]}:$ex" = "real:true" ] && real_true+=("$tag")
    [ "${m_class[$name]}:$ex" = "control:false" ] && control_false+="$tag "
    want+="${want:+ }$tag"
  done
  # A row that expects any query true must also show its premises reachable (§8; review Q3).
  case " ${m_expects[$name]} " in
    *=true\ *)
      case " ${m_defines[$name]} " in *" REACH "* | *" REACHOFF "*) ;; *) verdict 7 "models.tsv: $name expects a query true but defines neither REACH nor REACHOFF" ;; esac
      ;;
  esac
  [ "$got" = "$want" ] || verdict 7 "model $name: the model's query tags [$got] are not models.tsv's [$want]"
done
[ "${#real_true[@]}" -gt 0 ] || verdict 7 "no real model expects any query true: the run would prove nothing"
for tag in "${real_true[@]}"; do
  case $control_false in *" $tag "*) ;; *) verdict 7 "query $tag is expected true but no control row expects it false" ;; esac
done

if [ "$mode" = check ]; then
  verdict 0 "static checks only: models=${#names[@]} real-true=${#real_true[@]}, each with a control"
fi
if [ "$mode" = emit ]; then
  mkdir -p "$emit_dir" || verdict 1 "cannot create $emit_dir"
  for name in "${names[@]}"; do cp "$work/$name.pv" "$emit_dir/$name.pv" || verdict 1 "cannot write $emit_dir/$name.pv"; done
  verdict 0 "emitted ${#names[@]} models to $emit_dir (not run)"
fi

if [ "${#only[@]}" -gt 0 ]; then
  for name in "${only[@]}"; do [ -n "${m_class[$name]:-}" ] || verdict 2 "--only: no model named $name"; done
  names=("${only[@]}")
fi

# ---------------------------------------------------------------------------------------
# Prerequisites, the pinned tarball and the build.

[ "$(uname -s)" = Linux ] || verdict 3 "ProVerif builds and runs only under Linux (WSL2 included)"
for tool in tar sha256sum timeout curl; do
  command -v "$tool" >/dev/null 2>&1 || verdict 3 "$tool is not installed"
done

cache=${PROVERIF_CACHE:-$HOME/.cache/netcore-proverif}
mkdir -p "$cache/build" "$cache/runs" || verdict 1 "cannot create $cache"
tarball="$cache/$PV_TOP.tar.gz"
digest() { sha256sum "$1" | cut -d' ' -f1; }

if [ -e "$tarball" ]; then
  d=$(digest "$tarball")
  [ "$d" = "$PV_SHA256" ] || verdict 5 "cached $tarball has sha256 $d, not the pinned $PV_SHA256; refused (remove it by hand to re-fetch)"
else
  tmp="$tarball.part.$$"
  if [ -n "${PROVERIF_TARBALL:-}" ]; then
    cp "$PROVERIF_TARBALL" "$tmp" || verdict 4 "cannot copy PROVERIF_TARBALL=$PROVERIF_TARBALL"
  else
    curl -fsS --proto '=https' --tlsv1.2 --max-time 300 -o "$tmp" "$PV_URL" || { rm -f "$tmp"; verdict 4 "fetching $PV_URL failed"; }
  fi
  d=$(digest "$tmp")
  if [ "$d" != "$PV_SHA256" ]; then
    rm -f "$tmp"
    verdict 5 "the tarball has sha256 $d, not the pinned $PV_SHA256; refused"
  fi
  mv -f "$tmp" "$tarball" || verdict 1 "cannot move the tarball into $cache"
fi

# The digest is checked before the toolchain, so a wrong tarball is refused on any box.
for tool in ocamlopt ocamllex ocamlyacc gcc; do
  command -v "$tool" >/dev/null 2>&1 || verdict 3 "$tool is not installed (the operator runs: $APT_HINT)"
done
ocaml_v=$(ocamlopt -version 2>/dev/null) || verdict 3 "ocamlopt -version failed"
[ "$ocaml_v" = "$OCAML_VERSION" ]   || verdict 3 "ocamlopt is $ocaml_v, the pinned row says $OCAML_VERSION: rebuild, re-run, and update docs/DEPENDENCIES.md"

bdir="$cache/build/$PV_TOP-${PV_SHA256:0:12}-ocaml$ocaml_v"
pv="$bdir/$PV_TOP/proverif"
if [ ! -x "$pv" ]; then
  # Every entry must sit under $PV_TOP/, with no absolute path and no ".." component.
  listing=$(tar -tzf "$tarball") || verdict 6 "cannot list $tarball"
  bad=$(grep -vE "^$PV_TOP(/|\$)" <<<"$listing" | head -1 || true)
  [ -z "$bad" ] || verdict 6 "the tarball holds an entry outside $PV_TOP/: $bad"
  bad=$(grep -E '(^|/)\.\.(/|$)' <<<"$listing" | head -1 || true)
  [ -z "$bad" ] || verdict 6 "the tarball holds a '..' entry: $bad"
  tmpb=$(mktemp -d "$cache/build/tmp.XXXXXX") || verdict 6 "mktemp failed"
  tar -xzf "$tarball" -C "$tmpb" --no-same-owner || { rm -rf "$tmpb"; verdict 6 "extracting $tarball failed"; }
  if ! (cd "$tmpb/$PV_TOP" && sh ./build -nointeract) >"$tmpb/build.log" 2>&1; then
    tail -n 30 "$tmpb/build.log"
    verdict 6 "./build -nointeract failed (log above; tree kept at $tmpb)"
  fi
  [ -x "$tmpb/$PV_TOP/proverif" ] || { tail -n 30 "$tmpb/build.log"; verdict 6 "the build produced no proverif binary (tree kept at $tmpb)"; }
  rm -rf "$bdir"
  mv "$tmpb" "$bdir" || verdict 6 "cannot move the build into $bdir"
fi
banner=$("$pv" -help 2>&1 | head -n 1 || true)
case $banner in "Proverif $PV_VERSION."*) ;; *) verdict 6 "$pv does not report version $PV_VERSION: '$banner'" ;; esac
echo "proverif: $banner"
echo "proverif: built with OCaml $ocaml_v at $bdir"

# ---------------------------------------------------------------------------------------
# Running the models.

runs="$cache/runs/$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -p "$runs" || verdict 1 "cannot create $runs"
timeout_s=${PROVERIF_TIMEOUT:-3600}
case $timeout_s in '' | *[!0-9]*) verdict 2 "PROVERIF_TIMEOUT must be a whole number of seconds" ;; esac

mismatches=0
errors=0
timeouts=0
proved=0
attacks=0
reached=0
axiomatic=0
total=0
for name in "${names[@]}"; do
  cp "$work/$name.pv" "$runs/$name.pv"
  log="$runs/$name.log"
  start=$(date +%s)
  timeout "$timeout_s" "$pv" "$runs/$name.pv" >"$log" 2>&1
  rc=$?
  secs=$(($(date +%s) - start))
  if [ "$rc" -eq 124 ]; then
    echo "proverif: $name: TIMEOUT after ${timeout_s}s (log $log)"
    timeouts=$((timeouts + 1))
    continue
  fi
  if [ "$rc" -ne 0 ]; then
    tail -n 15 "$log"
    echo "proverif: $name: ProVerif exited $rc after ${secs}s (log $log)"
    errors=$((errors + 1))
    continue
  fi
  # The summary block: "Query <query> is true." / "is false." / "cannot be proved.".
  awk '/^Verification summary:/ { on = 1; next } on && /^-+$/ { exit } on && /^Query / { print }' "$log" >"$runs/$name.summary"
  declare -A got_by_sig=()
  nres=0
  while IFS= read -r res; do
    case $res in
      *" is true.") r=true ;;
      *" is false.") r=false ;;
      *" cannot be proved.") r=unknown ;;
      *) r=unparsed ;;
    esac
    sig=$(signature "$res")
    if [ -n "${got_by_sig[$sig]:-}" ]; then
      echo "proverif: $name: two results share the signature $sig"
      errors=$((errors + 1))
    fi
    got_by_sig[$sig]=$r
    nres=$((nres + 1))
  done <"$runs/$name.summary"
  ntags=$(wc -l <"$work/$name.tags")
  if [ "$nres" -ne "$ntags" ]; then
    echo "proverif: $name: $nres results for $ntags queries (log $log)"
    errors=$((errors + 1))
  fi
  for e in ${m_expects[$name]}; do
    tag=${e%%=*}
    ex=${e#*=}
    sig=$(awk -F'\t' -v t="$tag" '$1 == t { print $2 }' "$work/$name.tags")
    r=${got_by_sig[$sig]:-missing}
    total=$((total + 1))
    case $ex:$r in
      true:true) ok=ok; proved=$((proved + 1)) ;;
      false:false) ok=ok; attacks=$((attacks + 1)) ;;
      reached:false) ok=ok; reached=$((reached + 1)); r=reached ;;
      axiom:false) ok=ok; axiomatic=$((axiomatic + 1)); r=axiom ;;
      *) ok=MISMATCH; mismatches=$((mismatches + 1)) ;;
    esac
    echo "proverif: $name ${m_class[$name]} $tag expect=$ex got=$r $ok"
  done
  unset got_by_sig
  echo "proverif: $name: ${secs}s (log $log)"
done

echo "proverif: logs and models in $runs"
[ "$timeouts" -eq 0 ] || verdict 8 "$timeouts model(s) timed out after ${timeout_s}s"
[ "$errors" -eq 0 ] || verdict 1 "ProVerif failed on $errors model(s), or their results did not pair with their queries"
[ "$mismatches" -eq 0 ] || verdict 1 "$mismatches of $total results differ from their expectation"
verdict 0 "models=${#names[@]} queries=$total proved=$proved attacks=$attacks reached=$reached axiomatic=$axiomatic"
