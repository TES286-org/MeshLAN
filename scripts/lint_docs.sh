#!/usr/bin/env bash
# Enforce the mechanical documentation rules: 80-column wrap, no tabs,
# no trailing whitespace, language tags on fenced code blocks, one
# level-1 heading per file, and relative links that resolve. Run from
# the repository root or through scripts/.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
note() { printf 'lint_docs: %s\n' "$1"; fail=1; }

while IFS= read -r -d '' f; do
    # Tabs and trailing whitespace.
    if grep -qP '\t' "$f"; then
        note "tab found in $f"
    fi
    if grep -qP '[ \t]+$' "$f"; then
        note "trailing whitespace in $f"
    fi

    # One level-1 heading per file, at the top.
    h1=$(grep -c '^# ' "$f" || true)
    if [ "$h1" -ne 1 ]; then
        note "$h1 level-1 headings in $f, expected 1"
    fi
    if [ -n "$(sed -n '1,/^# /{/^# /!d}' "$f" | head -n -0)" ]; then
        note "heading not at top of $f"
    fi

    # Fenced blocks need a language tag, and lines inside them are
    # exempt from the wrap check. Track fence state in awk.
    awk -v file="$f" '
    BEGIN { fence = 0; n = 0 }
    /^```/ {
        if (fence == 0) {
            if ($0 ~ /^```$/) {
                printf("lint_docs: untagged fence in %s line %d\n", file, NR)
            }
            fence = 1
        } else {
            fence = 0
        }
        next
    }
    {
        if (fence == 1) next
        # Exempt table rows, bare URLs, and single unbreakable tokens.
        if ($0 ~ /^\|/) next
        if ($0 ~ /^https?:\/\//) next
        line = $0
        gsub(/[ \t]+$/, "", line)
        if (length(line) > 80 && NF > 1) {
            printf("lint_docs: %s line %d exceeds 80 columns\n", file, NR)
            bad = 1
        }
    }
    END { exit bad ? 1 : 0 }
    ' "$f" || fail=1

    # Relative links must resolve. Markdown links and image references.
    while IFS= read -r target; do
        [ -z "$target" ] && continue
        path=${target%%#*}
        [ -z "$path" ] && continue
        case "$path" in
            http://*|https://*|mailto:*) continue ;;
        esac
        if [ ! -e "$path" ]; then
            note "dead relative link $target in $f"
        fi
    done < <(grep -oP '\]\([^)]+\)' "$f" | sed 's/^\](\(.*\))$/\1/' || true)
done < <(find README.md CHANGELOG.md docs scripts -name '*.md' -print0 2>/dev/null)

exit "$fail"
