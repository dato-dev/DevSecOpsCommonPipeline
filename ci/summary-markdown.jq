def levels: ["critical", "high", "medium", "low", "info"];
def cell: tostring | gsub("[\r\n]"; " ") | gsub("\\|"; "\\|");
def cell_list: map(select(. != null and . != "")) | unique | map(cell) | join(", ");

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
	"\(.update | cell) | \($where | join(", ")) |";

(.rows[] |
	if .locations then package_markdown
	else
		"| \(.severity) | \(.tool) | `\(.rule)` | \(.title | cell | .[0:120]) | — | \(loc) |"
	end),
	(if .hidden > 0 then "\n…и ещё \(.hidden). Полные отчёты — в артефактах прогона." else empty end)
