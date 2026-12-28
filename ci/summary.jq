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
	[levels[] as $level | [$unique[] | select(.severity == $level)] | length |
		select(. > 0) | "\(.) \($level | .[0:1] | ascii_upcase)\($level[1:])"] as $counts |
	{
		severity: ($unique | min_by(.severity | rank) | .severity),
		tool: (map(.tool) | cell_list),
		rule: (map(.dependency.ids[]) | cell_list),
		title: ("\(.[0].dependency | package_key | join(": ") | cell) " +
			"\(map(.dependency.version) | cell_list) — \($counts | join(", "))"),
		locations: (map(.file) | unique)
	};

def loc: if .file == "" or .file == null then "—"
	elif $base == "" then "`\(.file)`" + (if .line > 0 then ":\(.line)" else "" end)
	elif .line > 0 then "[\(.file):\(.line)](\($base)/\(.file)#L\(.line))"
	else "[\(.file)](\($base)/\(.file))" end;

def grouped: (.dependency.name // "") != "" and (.dependency.ecosystem // "") != ""
	and (.dependency.ids | length) > 0 and all(.dependency.ids[]; type == "string" and length > 0);

([.[] | select(grouped)] | group_by(.dependency | package_key) | map(package_row))
+ [.[] | select(grouped | not)]
| map(select(.severity != "info" and .severity != "low"))
| sort_by(.severity | rank)
| (.[0:$top][] |
	if .locations then
		"| \(.severity) | \(.tool) | \(.rule) | \(.title) | \(.locations | map({file:.,line:0} | loc | cell) | join(", ")) |"
	else
		"| \(.severity) | \(.tool) | `\(.rule)` | \(.title | cell | .[0:120]) | \(loc) |"
	end),
	(if length > $top then "\n…и ещё \(length - $top). Полные отчёты — в артефактах прогона." else empty end)
