#!/usr/bin/env bash
# check-ruleset-doc.sh: fail when docs/security/SDLC.md describes the main-branch ruleset
# differently from the live ruleset, so the numbers in the document cannot go stale unnoticed.
#
# Compared, ruleset -> document:
#   - the number of required status-check contexts (the "names N required status-check
#     contexts" sentence), and the document's own list of context names against the ruleset's
#     (reported as missing / extra names, so a swapped job with an unchanged count is caught);
#   - the merge-queue method (the `merge_method: `X`` text).
#
# What it does NOT check (so a clean run is not a proof): the other merge-queue parameters
# (grouping_strategy, max_entries_*, check_response_timeout_minutes), the bypass actors, the
# rule types, the enforcement state, the dates in the prose, and any other document. The
# sentences it reads are matched literally; if SDLC.md is reworded so they no longer match the
# run fails with exit 2 (it never passes on a document it could not read).
#
# Usage:
#   scripts/docs/check-ruleset-doc.sh [--doc FILE] [--fixture FILE | --ruleset-id ID] [--repo OWNER/REPO]
#   scripts/docs/check-ruleset-doc.sh --print-doc [--doc FILE]
# Without --fixture the ruleset is read live: `gh api repos/<repo>/rulesets/<id>` (GH names
# another binary, e.g. GH=kgh). --fixture reads a recorded ruleset JSON instead (offline; the
# unit test uses it). --print-doc prints what was read from the document and exits.
# Defaults: --doc docs/security/SDLC.md (repository root), --ruleset-id 23534382,
# --repo keyorixhq/keyorix.
# Output: progress on stderr, one line per finding on stdout.
# Exit: 0 document matches, 1 drift found, 2 usage, read or parse error.
set -u
export LC_ALL=C # sort and comm must agree with jq's code-point order

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

doc="$repo_root/docs/security/SDLC.md"
fixture=""
ruleset_id="23534382"
repo="keyorixhq/keyorix"
print_doc=0
gh_bin="${GH:-gh}"

say() { printf 'check-ruleset-doc: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 2; }

while [ $# -gt 0 ]; do
	case "$1" in
	--doc) [ $# -ge 2 ] || die "--doc needs a file"; doc="$2"; shift 2 ;;
	--fixture) [ $# -ge 2 ] || die "--fixture needs a file"; fixture="$2"; shift 2 ;;
	--ruleset-id) [ $# -ge 2 ] || die "--ruleset-id needs an id"; ruleset_id="$2"; shift 2 ;;
	--repo) [ $# -ge 2 ] || die "--repo needs OWNER/REPO"; repo="$2"; shift 2 ;;
	--print-doc) print_doc=1; shift ;;
	-h | --help) sed -n '2,/^set -u/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1 (see --help)" ;;
	esac
done

command -v jq >/dev/null 2>&1 || die "jq is required"
[ -r "$doc" ] || die "cannot read document: $doc"

# The document read as one line, so a sentence wrapped over lines still matches.
flat=$(tr '\n' ' ' <"$doc" | tr -s ' ')

# doc side
count_hits=$(printf '%s' "$flat" | grep -oE 'names [0-9]+ required status-check contexts' || true)
[ "$(printf '%s' "$count_hits" | grep -c .)" -eq 1 ] ||
	die "$doc: expected exactly one 'names N required status-check contexts' sentence, found $(printf '%s' "$count_hits" | grep -c .)"
doc_count=$(printf '%s' "$count_hits" | grep -oE '[0-9]+')

method_hits=$(printf '%s' "$flat" | grep -oE 'merge_method: `?[A-Z_]+' || true)
[ "$(printf '%s' "$method_hits" | grep -c .)" -eq 1 ] ||
	die "$doc: expected exactly one 'merge_method: \`X\`' text, found $(printf '%s' "$method_hits" | grep -c .)"
doc_method=$(printf '%s' "$method_hits" | grep -oE '[A-Z_]+$')

bt=$(printf '\140') # a backtick, kept out of single quotes
case "$flat" in
*'required status-check contexts:'*'The list changes'*) ;;
*) die "$doc: cannot find the context list between 'required status-check contexts:' and 'The list changes'" ;;
esac
doc_names=$(printf '%s' "$flat" | sed -E 's/.*required status-check contexts:(.*)/\1/; s/The list changes.*//' |
	grep -oE "${bt}[^${bt}]+${bt}" | tr -d "$bt" | sort -u)
doc_listed=$(printf '%s' "$doc_names" | grep -c .)
[ "$doc_listed" -gt 0 ] || die "$doc: the context list is empty"

if [ "$print_doc" -eq 1 ]; then
	printf 'count=%s method=%s listed=%s\n' "$doc_count" "$doc_method" "$doc_listed"
	exit 0
fi

# ruleset side
if [ -n "$fixture" ]; then
	[ -r "$fixture" ] || die "cannot read fixture: $fixture"
	say "reading ruleset from fixture $fixture"
	ruleset=$(cat "$fixture")
else
	say "reading ruleset $ruleset_id of $repo with: $gh_bin api repos/$repo/rulesets/$ruleset_id"
	ruleset=$("$gh_bin" api "repos/$repo/rulesets/$ruleset_id") ||
		die "$gh_bin api failed (token without read access to rulesets, or no network?)"
fi
printf '%s' "$ruleset" | jq -e 'type == "object" and (.rules | type == "array")' >/dev/null 2>&1 ||
	die "ruleset JSON has no .rules array"

rs_names=$(printf '%s' "$ruleset" |
	jq -r '[.rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context] | unique | .[]')
rs_count=$(printf '%s' "$rs_names" | grep -c .)
rs_method=$(printf '%s' "$ruleset" | jq -r '[.rules[] | select(.type == "merge_queue") | .parameters.merge_method][0] // ""')

say "ruleset: $rs_count required contexts, merge method '${rs_method:-none}'; document: states $doc_count, lists $doc_listed, merge method '$doc_method'"

findings=0
finding() { printf '%s\n' "$*"; findings=$((findings + 1)); }

[ "$rs_count" -eq 0 ] && finding "ruleset has no required_status_checks contexts, document says $doc_count"
[ "$rs_count" -ne 0 ] && [ "$rs_count" != "$doc_count" ] &&
	finding "required status-check contexts: ruleset has $rs_count, document says $doc_count"
[ "$doc_listed" != "$doc_count" ] &&
	finding "document is inconsistent: it says $doc_count contexts but lists $doc_listed"
if [ -z "$rs_method" ]; then
	finding "merge queue method: ruleset has no merge_queue rule, document says $doc_method"
elif [ "$rs_method" != "$doc_method" ]; then
	finding "merge queue method: ruleset has $rs_method, document says $doc_method"
fi

missing=$(comm -23 <(printf '%s\n' "$rs_names") <(printf '%s\n' "$doc_names") | paste -sd ' ' -)
extra=$(comm -13 <(printf '%s\n' "$rs_names") <(printf '%s\n' "$doc_names") | paste -sd ' ' -)
[ -n "$missing" ] && finding "contexts in the ruleset but not in the document: $missing"
[ -n "$extra" ] && finding "contexts in the document but not in the ruleset: $extra"

if [ "$findings" -gt 0 ]; then
	say "DRIFT: $findings finding(s); update $doc to match the ruleset"
	exit 1
fi
say "ok: $doc matches ruleset $ruleset_id"
exit 0
