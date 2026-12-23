# Generates one ProVerif model from tools/proverif/handshake.pvt.
#
#   awk -v defines="Q1 Q3INJ NOADDR" -f tools/proverif/gen.awk tools/proverif/handshake.pvt
#
# A directive is a whole line: a comment opener directly followed by "#if NAME",
# "#if !NAME", "#else" or "#endif", then the comment closer; blocks nest. Every other line
# is copied when every enclosing condition holds. Fails (exit 7, a message on stderr,
# nothing trusted on stdout) on an unknown or malformed directive, an unbalanced block, a
# second else, or a define the template never tests, so a mistyped mutation cannot
# silently generate the real model.
# POSIX awk only (gawk on Windows, mawk or gawk on Ubuntu).

function fail(msg) {
  printf "gen.awk: %s:%d: %s\n", FILENAME, FNR, msg > "/dev/stderr"
  failed = 1
  exit 7
}

BEGIN {
  failed = 0
  n = split(defines, d, /[ \t]+/)
  for (i = 1; i <= n; i++) if (d[i] != "") def[d[i]] = 1
  depth = 0
  active[0] = 1
}

{
  line = $0
  sub(/\r$/, "", line)
  if (line ~ /^[ \t]*\(\*#if !?[A-Z][A-Z0-9_]*\*\)[ \t]*$/) {
    name = line
    sub(/^[ \t]*\(\*#if /, "", name)
    sub(/\*\)[ \t]*$/, "", name)
    neg = 0
    if (substr(name, 1, 1) == "!") { neg = 1; name = substr(name, 2) }
    used[name] = 1
    cond = (name in def) ? 1 : 0
    if (neg) cond = 1 - cond
    depth++
    cnd[depth] = cond
    seenelse[depth] = 0
    active[depth] = active[depth - 1] && cond
    next
  }
  if (line ~ /^[ \t]*\(\*#else\*\)[ \t]*$/) {
    if (depth == 0) fail("else outside any if")
    if (seenelse[depth]) fail("a second else in one block")
    seenelse[depth] = 1
    active[depth] = active[depth - 1] && !cnd[depth]
    next
  }
  if (line ~ /^[ \t]*\(\*#endif\*\)[ \t]*$/) {
    if (depth == 0) fail("endif outside any if")
    depth--
    next
  }
  if (line ~ /\(\*#/) fail("unknown or malformed directive: " line)
  if (active[depth]) print line
}

END {
  if (failed) exit 7
  if (depth != 0) { printf "gen.awk: %d unclosed if block(s)\n", depth > "/dev/stderr"; exit 7 }
  for (k in def) if (!(k in used)) { printf "gen.awk: define %s is never tested by the template\n", k > "/dev/stderr"; exit 7 }
}
