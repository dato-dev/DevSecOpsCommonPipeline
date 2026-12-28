def cell: tostring | gsub("[\r\n]"; " ") | gsub("[\u2013\u2014]"; "-") | gsub("\\|"; "\\|") | gsub("<"; "&lt;");
def lines: map(select(. != null and . != "")) | unique | map(cell) | join("<br>");

def loc: if .file == "" or .file == null then "-"
	elif $base == "" then "`\(.file)`" + (if .line > 0 then ":\(.line)" else "" end)
	elif .line > 0 then "[\(.file):\(.line)](\($base)/\(.file)#L\(.line))"
	else "[\(.file)](\($base)/\(.file))" end;

def destination:
	if .target == null then
		if .rejected.version then "Проверить вручную<br>Версия \(.rejected.version | cell) остаётся уязвимой"
		elif (.missing["без исправления"] | length) == (.ids | length) then "Исправления нет"
		else "Проверить вручную" end
	elif (.missing | length) > 0 then
		(.ids | length) as $total |
		([.missing[][]] | length) as $unknown |
		"**\(.target | cell)** (закроет \($total - $unknown) из \($total))"
	else "**\(.target | cell)**" end;

def package_markdown:
	[.counts[] | .level as $level |
		"\(.count) \($level | .[0:1] | ascii_upcase)\($level[1:])"] as $breakdown |
	[.updates[] | if .installed == [] then "Неизвестно" else .installed | join(", ") | cell end] as $versions |
	[.updates[] | .paths | map({file:.,line:0} | loc | cell) | join(", ") | if . == "" then "-" else . end] as $where |
	"| \(.severity) | \(.package | join(": ") | cell) | \($versions | join("<br>")) | " +
	"\(.updates | map(destination) | join("<br>")) | \($where | join("<br>")) | \($breakdown | join(", ")) |";

def reason($id):
	if (.rejected.ids // [] | index($id)) != null then
		"Версия \(.rejected.version) остаётся уязвимой"
	elif (.missing["без исправления"] // [] | index($id)) != null then "Исправления нет"
	elif (.missing["нет данных"] // [] | index($id)) != null then "Подходящая версия неизвестна"
	elif .fixes[$id] then "Исправление только для этой находки: \(.fixes[$id])"
	elif .target then "Обновить до \(.target)"
	else "Проверьте версию вручную" end;

def detail:
	. as $pkg |
	"<details><summary>\(.package | join(": ") | cell) · Уязвимости: \(.aliases | length) · \(.tools | unique | join(", ") | cell)</summary>\n",
	(if (.manifests - .locations | length) > 0 then "Файлы, которые проверил pip-audit: \(.manifests - .locations | lines)\n" else empty end),
	"| Идентификатор | Другие ID той же уязвимости | Что известно об исправлении |",
	"|---|---|---|",
	(.aliases | to_entries[] | .key as $id |
		(.value | map(select(startswith("CVE-")))) as $cves |
		(if ($cves | length) > 0 then $cves else [$id] end) as $primary |
		[$pkg.updates[] | select(.ids | index($id)) |
			(if ($pkg.updates | length) > 1 then "Для \(.installed | join(", ")): " else "" end) + reason($id)] as $notes |
		"| \($primary | lines) | \((.value - $primary) | lines) | \($notes | map(cell) | join("<br>")) |"),
	"\n</details>\n";

(.rows | map(select(.locations))) as $packages |
(.rows | map(select(.locations | not))) as $other |
(if ($packages | length) > 0 then
	"### Обновление зависимостей\n",
	"| Важность | Пакет | Установлено | Обновить до | Где изменить | Уязвимости |",
	"|---|---|---|---|---|---|",
	($packages[] | package_markdown), ""
else empty end),
(if ($other | length) > 0 then
	"### Другие находки\n",
	"| Важность | Инструмент | Где | Описание | Правило |",
	"|---|---|---|---|---|",
	($other[] | "| \(.severity) | \(.tool | cell) | \(loc | cell) | \(.title | cell) | `\(.rule | cell)` |")
else empty end),
(if ($packages | length) > 0 then "\n### Уязвимости по пакетам\n", ($packages[] | detail) else empty end),
(if .hidden > 0 then "\n…и ещё \(.hidden). Полные отчёты в артефактах прогона." else empty end)
