def levels: ["critical", "high", "medium", "low", "info"];
def rank: . as $s | (levels | index($s)) // 5;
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
	) | .groups;

def package_row:
	vulnerabilities as $issues |
	($issues | map(min_by(.severity | rank))) as $unique |
	{
		issues: $issues,
		severity: ($unique | min_by(.severity | rank) | .severity),
		counts: ($unique | group_by(.severity) | sort_by(.[0].severity | rank)
			| map({level: .[0].severity, count: length})),
		package: (.[0].dependency | package_key),
		tools: map(.tool),
		ids: map(.dependency.ids[]),
		versions: map(.dependency.version),
		locations: [ .[] | select(.dependency.manifests == null) | .file ] | unique,
		manifests: [ .[].dependency.manifests[]? ] | unique
	};

def grouped: (.dependency.name // "") != "" and (.dependency.ecosystem // "") != ""
	and (.dependency.ids | length) > 0 and all(.dependency.ids[]; type == "string" and length > 0);

def totals($label):
	. as $items |
	[$label, length, (levels[] as $level | [$items[] | select(.severity == $level)] | length)];

# Один CVE может затрагивать несколько пакетов. В общем счётчике оставляем
# одну запись с максимальной важностью, в строках пакетов — локальные оценки.
[.[] | select(grouped)] as $deps |
($deps | group_by(.dependency | package_key) | map(package_row)) as $packages |
($deps | map({severity, dependency:{ids: .dependency.ids}})
	| unique_by([.dependency.ids, .severity])
	| vulnerabilities | map(min_by(.severity | rank))) as $unique |
($packages + [.[] | select(grouped | not)]
	| map(select(.severity != "info" and .severity != "low"))
	| sort_by(.severity | rank)) as $visible |
{
	totals: [($packages | totals("Пакеты")), ($unique | totals("Уникальные уязвимости"))],
	rows: $visible[0:$top],
	hidden: ($visible[$top:] | length)
}
