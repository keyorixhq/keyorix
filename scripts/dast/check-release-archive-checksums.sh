#!/usr/bin/env bash
# scripts/dast/check-release-archive-checksums.sh -- guard: a Dockerfile that downloads a release archive
# (.zip, .tar.gz, .tgz, .tar.xz, .tar.bz2) with wget or curl must verify its SHA-256 before it uses it.
#
# Why (SUPPLY-TAILS-DEC31-1): scripts/dast/Dockerfile.scanner unzipped the nuclei release with no check, so a
# swapped or truncated download went straight into the scanner image. The rule, per Dockerfile instruction:
#   RUN ... wget|curl <archive> ... sha256sum -c | shasum -a 256 -c ... unzip|tar ...
# The check must sit in the SAME RUN, after the download and before the first unpack (or, when nothing is
# unpacked there, anywhere after the download). A download whose check is in a later RUN is reported too:
# the guard fails closed, so split the instruction or move the check next to the download.
# `ADD <url-to-archive>` is held to the same rule and needs ADD --checksum=sha256:<hex>.
#
# What it does NOT check: that the hash is the right one (it is compared by the build, not here), downloads
# that are not archives (a plain binary, a script), downloads outside Dockerfiles (shell scripts, CI), and
# archives named only through a variable that never shows an extension in the instruction.
#
# Usage:  scripts/dast/check-release-archive-checksums.sh [ROOT]   check every Dockerfile under ROOT (default:
#                                                                  the repo root); exit 1 on an offender
#         scripts/dast/check-release-archive-checksums.sh --self-test   prove it is red on a bad case, green on a good one
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

say() { printf 'check-release-archive-checksums: %s\n' "$*"; }

# scan_file FILE: prints one line per offending instruction ("FILE:LINE: reason"); exit status 0 always
scan_file() {
    awk -v file="$1" '
    function flush(   l, rest, dpos, cpos, epos, d, c, e, arch) {
        if (cur == "") return
        l = cur; cur = ""
        sub(/^[ \t]+/, "", l)
        arch = "[.](zip|tgz|tar[.](gz|xz|bz2))([^A-Za-z0-9]|$)"
        if (toupper(substr(l, 1, 4)) == "ADD ") {
            if (l ~ /https?:\/\// && l ~ arch && l !~ /--checksum=/)
                printf "%s:%d: ADD of a remote archive without --checksum=sha256:<hex>\n", file, start
            return
        }
        if (toupper(substr(l, 1, 4)) != "RUN ") return
        # command position only: "apt-get install wget unzip" installs the tools, it downloads and unpacks nothing
        if (!match(l, /(^RUN|&&|;|[|]|[(])[ \t]+(wget|curl)[ \t]/)) return
        if (l !~ arch) return
        dpos = RSTART + RLENGTH
        rest = substr(l, dpos)
        cpos = 0
        if (match(rest, /(^|[^A-Za-z0-9_.\/-])sha256sum[^|&;]*[ \t](-c|--check)([ \t]|$)/)) cpos = RSTART
        if (match(rest, /(^|[^A-Za-z0-9_.\/-])shasum[^|&;]*-a[ \t]*256[^|&;]*[ \t](-c|--check)([ \t]|$)/) && (cpos == 0 || RSTART < cpos)) cpos = RSTART
        epos = 0
        if (match(rest, /(&&|;|[|]|[(])[ \t]+(unzip|tar|bsdtar|gunzip|7z)[ \t]/)) epos = RSTART
        if (cpos == 0)
            printf "%s:%d: downloads a release archive with wget/curl and never runs sha256sum -c / shasum -a 256 -c in the same RUN\n", file, start
        else if (epos != 0 && epos < cpos)
            printf "%s:%d: unpacks the release archive before its checksum is verified\n", file, start
    }
    {
        line = $0
        if (cur == "" && line ~ /^[ \t]*#/) next      # a comment line outside an instruction
        if (cur != "" && line ~ /^[ \t]*#/) next      # a comment line inside a continued instruction
        if (cur == "") start = NR
        if (line ~ /\\[ \t]*$/) { sub(/\\[ \t]*$/, "", line); cur = cur " " line; next }
        cur = cur " " line
        flush()
    }
    END { flush() }
    ' "$1"
}

# list_dockerfiles ROOT: tracked Dockerfiles when ROOT is a git work tree, otherwise a find
list_dockerfiles() {
    if git -C "$1" rev-parse --is-inside-work-tree >/dev/null 2>&1 && [ "$(git -C "$1" rev-parse --show-toplevel)" = "$(cd "$1" && pwd -P)" ]; then
        git -C "$1" ls-files -- '*Dockerfile*' '*Containerfile*' '*.dockerfile'
    else
        (cd "$1" && find . -type f \( -name '*Dockerfile*' -o -name '*Containerfile*' -o -name '*.dockerfile' \) -not -path '*/node_modules/*' | sed 's|^\./||')
    fi
}

check_root() { # ROOT: prints offenders; returns 1 if any
    local root=$1 f n=0 bad=0 out
    say "scanning Dockerfiles under $root"
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        n=$((n + 1))
        out=$(scan_file "$root/$f")
        if [ -n "$out" ]; then
            printf '%s\n' "${out//$root\//}"
            bad=$((bad + 1))
        fi
    done < <(list_dockerfiles "$root")
    if [ "$n" -eq 0 ]; then say "FAIL: found no Dockerfile under $root, so this check would prove nothing"; return 1; fi
    if [ "$bad" -gt 0 ]; then say "FAIL: $bad of $n Dockerfiles download a release archive without a checksum check (see above)"; return 1; fi
    say "ok: $n Dockerfiles checked, no unverified release archive download"
}

self_test() {
    local d fails=0
    d=$(mktemp -d)
    trap 'rm -rf "$d"' RETURN
    mk() { mkdir -p "$d/$1"; cat >"$d/$1/Dockerfile"; } # CASE: the Dockerfile on stdin
    expect() { # CASE red|green
        local out rc=0
        out=$(scan_file "$d/$1/Dockerfile") || true
        if [ -n "$out" ]; then rc=1; fi
        if { [ "$2" = red ] && [ "$rc" = 1 ]; } || { [ "$2" = green ] && [ "$rc" = 0 ]; }; then
            say "self-test ok: $1 is $2"
        else
            say "self-test FAIL: $1 should be $2, scan said: ${out:-nothing}"
            fails=$((fails + 1))
        fi
    }
    mk wget-no-check <<'EOF'
FROM debian
RUN wget -qO /tmp/x.zip "https://example.invalid/x_1.zip" \
    && unzip /tmp/x.zip x -d /usr/local/bin/
EOF
    mk curl-tgz-no-check <<'EOF'
FROM debian
RUN curl -fsSL -o /tmp/x.tar.gz https://example.invalid/x.tar.gz && tar -xzf /tmp/x.tar.gz -C /opt
EOF
    mk check-after-unpack <<'EOF'
FROM debian
RUN wget -qO /tmp/x.tgz https://example.invalid/x.tgz \
    && tar -xzf /tmp/x.tgz -C /opt \
    && echo "abc  /tmp/x.tgz" | sha256sum -c -
EOF
    mk add-no-checksum <<'EOF'
FROM debian
ADD https://example.invalid/x.tar.gz /opt/
EOF
    mk check-in-later-run <<'EOF'
FROM debian
RUN wget -qO /tmp/x.zip https://example.invalid/x.zip
RUN echo "abc  /tmp/x.zip" | sha256sum -c - && unzip /tmp/x.zip
EOF
    mk sha256sum-ok <<'EOF'
FROM debian
ARG X_SHA256=abc
RUN wget -qO /tmp/x.zip "https://example.invalid/x_${V}.zip" \
    # a comment inside the instruction
    && echo "${X_SHA256}  /tmp/x.zip" | sha256sum -c - \
    && unzip /tmp/x.zip x -d /usr/local/bin/
EOF
    mk shasum-ok <<'EOF'
FROM debian
RUN curl -fsSLo /tmp/x.tar.gz https://example.invalid/x.tar.gz \
    && echo "abc  /tmp/x.tar.gz" | shasum -a 256 -c - \
    && tar -xzf /tmp/x.tar.gz -C /opt
EOF
    mk add-checksum-ok <<'EOF'
FROM debian
ADD --checksum=sha256:abc https://example.invalid/x.tar.gz /opt/
EOF
    mk apt-install-names-tools <<'EOF'
FROM debian
ARG X_SHA256=abc
RUN apt-get install -y wget unzip \
    && wget -qO /tmp/x.zip https://example.invalid/x.zip \
    && echo "${X_SHA256}  /tmp/x.zip" | sha256sum -c - \
    && unzip /tmp/x.zip
EOF
    mk not-an-archive <<'EOF'
FROM debian
# wget of a plain binary or a health probe is out of scope
HEALTHCHECK CMD wget -q --spider http://127.0.0.1/health || exit 1
RUN wget -qO /usr/local/bin/tool https://example.invalid/tool && chmod +x /usr/local/bin/tool
EOF
    expect wget-no-check red
    expect curl-tgz-no-check red
    expect check-after-unpack red
    expect add-no-checksum red
    expect check-in-later-run red
    expect sha256sum-ok green
    expect shasum-ok green
    expect add-checksum-ok green
    expect apt-install-names-tools green
    expect not-an-archive green
    # the whole-root path: a tree with one bad file fails, a tree with none passes, an empty tree fails
    mkdir -p "$d/tree-bad" "$d/tree-good" "$d/tree-empty"
    cp "$d/wget-no-check/Dockerfile" "$d/tree-bad/Dockerfile"
    cp "$d/sha256sum-ok/Dockerfile" "$d/tree-good/Dockerfile"
    if check_root "$d/tree-bad" >/dev/null; then say "self-test FAIL: tree-bad passed"; fails=$((fails + 1)); else say "self-test ok: tree-bad fails"; fi
    if check_root "$d/tree-good" >/dev/null; then say "self-test ok: tree-good passes"; else say "self-test FAIL: tree-good failed"; fails=$((fails + 1)); fi
    if check_root "$d/tree-empty" >/dev/null; then say "self-test FAIL: an empty tree passed"; fails=$((fails + 1)); else say "self-test ok: an empty tree fails"; fi
    if [ "$fails" -gt 0 ]; then say "self-test: $fails case(s) failed"; return 1; fi
    say "self-test: all cases ok"
}

case "${1:-}" in
    --self-test) self_test ;;
    -h | --help) sed -n '2,19p' "${BASH_SOURCE[0]}" ;;
    *) check_root "${1:-$(cd "$HERE/../.." && pwd)}" ;;
esac
