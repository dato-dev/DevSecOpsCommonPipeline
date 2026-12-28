def levels: ["critical", "high", "medium", "low", "info"];
def rank: . as $s | (levels | index($s)) // 5;
def cell: tostring | gsub("[\r\n]"; " ") | gsub("\\|"; "\\|");
def cell_list: map(select(. != null and . != "")) | unique | map(cell) | join(", ");

# В PyPI дефис, точка и подчёркивание эквивалентны.
def package_key:
	[.ecosystem, (if .ecosystem == "PyPI" then .name | ascii_downcase | gsub("[-_.]+"; "-")
		else .name end)];

# Группа OSV может связать два ранее независимых идентификатора.
# Храним каждый набор алиасов под первым ID и обновляем обратный индекс.
def vulnerabilities:
	reduce .[] as $finding ({by_id:{}, groups:{}};
		$finding.dependency.ids as $ids |
		([.by_id[$ids[]] // empty] | unique) as $old |
		([$finding] + [ $old[] as $key | .groups[$key][] ]) as $members |
		($members | map(.dependency.ids[]) | unique) as $aliases |
		reduce $old[] as $key (. ; del(.groups[$key])) |
		.groups[$aliases[0]] = $members |
		reduce $aliases[] as $id (. ; .by_id[$id] = $aliases[0])
	) | .groups | map(min_by(.severity | rank));

def package_row:
	vulnerabilities as $unique |
	{
		severity: ($unique | min_by(.severity | rank) | .severity),
		counts: ($unique | group_by(.severity) | map({key: .[0].severity, value: length}) | from_entries),
		package: (.[0].dependency | package_key),
		tools: map(.tool),
		ids: map(.dependency.ids[]),
		versions: map(.dependency.version),
		locations: [ .[] | select(.dependency.manifests == null) | .file ] | unique,
		manifests: [ .[].dependency.manifests[]? ] | unique
	};

def loc: if .file == "" or .file == null then "—"
	elif $base == "" then "`\(.file)`" + (if .line > 0 then ":\(.line)" else "" end)
	elif .line > 0 then "[\(.file):\(.line)](\($base)/\(.file)#L\(.line))"
	else "[\(.file)](\($base)/\(.file))" end;

def package_markdown:
	.counts as $counts |
	[levels[] as $level | $counts[$level] | select(. != null) |
		"\(.) \($level | .[0:1] | ascii_upcase)\($level[1:])"] as $breakdown |
	(.locations | map({file:.,line:0} | loc | cell)) as $paths |
	(.manifests - .locations) as $inputs |
	($paths + [ $inputs | select(length > 0) | "вход pip-audit: " + cell_list ]) as $where |
	"| \(.severity) | \(.tools | cell_list) | \(.ids | cell_list) | " +
	"\(.package | join(": ") | cell) \(.versions | cell_list) — \($breakdown | join(", ")) | " +
	"\($where | join(", ")) |";

def grouped: (.dependency.name // "") != "" and (.dependency.ecosystem // "") != ""
	and (.dependency.ids | length) > 0 and all(.dependency.ids[]; type == "string" and length > 0);

([.[] | select(grouped)] | group_by(.dependency | package_key) | map(package_row))
+ [.[] | select(grouped | not)]
| map(select(.severity != "info" and .severity != "low"))
| sort_by(.severity | rank)
| (.[0:$top][] |
	if .locations then package_markdown
	else
		"| \(.severity) | \(.tool) | `\(.rule)` | \(.title | cell | .[0:120]) | \(loc) |"
	end),
	(if length > $top then "\n…и ещё \(length - $top). Полные отчёты — в артефактах прогона." else empty end)
