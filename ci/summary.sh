#!/bin/sh
# Сводка в markdown: в Summary прогона и комментарием в PR.
#
#   sh ci/summary.sh > summary.md
#
# Комментарий один на PR и переписывается на каждом прогоне (ci/pr-comment.sh
# ищет маркер ниже). Двадцать комментариев от бота под одним PR читать никто
# не будет, а перезаписанный — прочитают, потому что он всегда последний.
set -u
SEC_LIB=${SEC_LIB:-$(dirname -- "$0")/lib.sh}
. "$SEC_LIB"

MARKER='<!-- devsecops-common-pipeline -->'
TOP=${SEC_SUMMARY_TOP:-20}

all=$(mktemp) || exit 1
trap 'rm -f "$all" "$all.rows" "$all.updates"' EXIT INT TERM
find "$SEC_REPORT_DIR" -name '*.norm.json' -type f 2>/dev/null |
	sort | xargs -r cat 2>/dev/null | jq -cs 'add // []' >"$all"

echo "$MARKER"
echo "## Проверки безопасности"
echo

if ! find "$SEC_REPORT_DIR" -name '*.norm.json' -type f 2>/dev/null | grep -q .; then
	echo "Ни один инструмент не отработал — смотрите логи job'ов."
	exit 0
fi

total=$(jq 'length' "$all")
if [ "$total" = "0" ]; then
	echo "Находок нет."
	exit 0
fi

jq --argjson top "$TOP" \
	-f "$SEC_ROOT/ci/summary.jq" "$all" >"$all.rows" || exit 1

if [ "$(jq '.totals[0][1]' "$all.rows")" -gt 0 ]; then
	echo "### Зависимости"
	echo
	echo "| Показатель | Всего | Critical | High | Medium | Low | Info |"
	echo "|---|--:|--:|--:|--:|--:|--:|"
	jq -r '.totals[] | "| " + join(" | ") + " |"' "$all.rows"
	echo
fi

echo "### Исходные находки по инструментам"
echo
echo "| Инструмент | Категория | Critical | High | Medium | Low | Info |"
echo "|---|---|--:|--:|--:|--:|--:|"
jq -r '
	def n($t; $s): [.[] | select(.tool == $t and .severity == $s)] | length;
	. as $f | [$f[].tool] | unique | .[] as $t |
	"| \($t) | \([$f[] | select(.tool == $t) | .category] | first) " +
	"| \($f | n($t; "critical")) | \($f | n($t; "high")) | \($f | n($t; "medium")) " +
	"| \($f | n($t; "low")) | \($f | n($t; "info")) |"' "$all"
echo

# Ссылки на строки кода собираются только в GitHub Actions: вне его нет ни
# GITHUB_REPOSITORY, ни коммита, и путь остаётся просто путём.
base=""
[ -n "${GITHUB_REPOSITORY:-}" ] && [ -n "${GITHUB_SHA:-}" ] &&
	base="${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_REPOSITORY/blob/$GITHUB_SHA"

python3 "$SEC_ROOT/ci/updates.py" <"$all.rows" >"$all.updates" || exit 1
shown=$(jq -r --arg base "$base" -f "$SEC_ROOT/ci/summary-markdown.jq" "$all.updates") || exit 1

if [ -n "$shown" ]; then
	echo "### Находки medium и выше"
	echo
	echo "| Важность | Инструмент | Правило | Что | Обновление | Где |"
	echo "|---|---|---|---|---|---|"
	printf '%s\n' "$shown"
	echo
fi

echo "<sub>Всего находок: $total. Отчёты всех инструментов приложены артефактом \`security-reports\`.</sub>"
