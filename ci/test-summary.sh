#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export SEC_ROOT="$PWD"
unset GITHUB_REPOSITORY GITHUB_SHA SEC_SUMMARY_TOP
SEC_REPORT_DIR=$(mktemp -d)
export SEC_REPORT_DIR
trap 'rm -rf "$SEC_REPORT_DIR"' EXIT
SEC_SRC=/src

normalize() (
	tool=$1
	OUT_JSON="$SEC_REPORT_DIR/$tool.json"
	cat >"$OUT_JSON"
	. "./ci/tools/$tool.sh"
	tool_norm >"$SEC_REPORT_DIR/$tool.raw"
	jq --arg tool "$tool" 'map(. + {tool:$tool, category:"deps"})' \
		"$SEC_REPORT_DIR/$tool.raw" >"$SEC_REPORT_DIR/$tool.norm.json"
)

normalize osv-scanner <<'JSON'
{"results":[{"source":{"path":"/src/a/requirements.txt"},"packages":[{
  "package":{"name":"Test_A","version":"1.0","ecosystem":"PyPI"},
  "groups":[{"ids":["GHSA-a","CVE-1"],"max_severity":"5.0"}],
  "vulnerabilities":[{"id":"GHSA-a","aliases":["CVE-1"],"affected":[{
    "package":{"name":"Test_A","ecosystem":"PyPI"},
    "ranges":[{"events":[{"introduced":"0"},{"fixed":"1.2"}]}]}]}]
}]}]}
JSON
jq -e '.[0] | .file=="a/requirements.txt" and .dependency.name=="Test_A" and
	.dependency.ecosystem=="PyPI" and .dependency.version=="1.0" and
	.dependency.ids==["CVE-1","GHSA-a"] and .dependency.fixes==["1.2"]' \
	"$SEC_REPORT_DIR/osv-scanner.norm.json"

normalize trivy-fs <<'JSON'
{"Results":[{"Target":"b/requirements.txt","Type":"pip","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"1.1","VulnerabilityID":"CVE-1","FixedVersion":"1.4, 2.3","Severity":"HIGH"},
  {"PkgName":"test-a","InstalledVersion":"1.1","VulnerabilityID":"CVE-2","Severity":"CRITICAL"}],
  "Secrets":[{"RuleID":"key","Title":"Secret","Severity":"HIGH"}],
  "Misconfigurations":[{"ID":"cfg","Title":"Config","Severity":"HIGH"}]}]}
JSON
jq -e '.[0].dependency == {status:null,name:"test-a",version:"1.1",ecosystem:"PyPI",ids:["CVE-1"],fixes:["1.4","2.3"]}
	and .[1].dependency.fixes==[] and .[2].dependency==null and .[3].dependency==null' \
	"$SEC_REPORT_DIR/trivy-fs.norm.json"

reqs="/src/c/requirements-dev.txt
/src/requirements.txt"
normalize pip-audit <<'JSON'
{"dependencies":[{"name":"test-a","version":"1.0","vulns":[
  {"id":"PYSEC-1","aliases":["GHSA-a"],"fix_versions":["1.2"]}]}]}
JSON
jq -e '.[0].dependency == {manifests:["c/requirements-dev.txt","requirements.txt"],name:"test-a",ecosystem:"PyPI",version:"1.0",ids:["GHSA-a","PYSEC-1"],fixes:["1.2"]}' \
	"$SEC_REPORT_DIR/pip-audit.norm.json"

sh ci/summary.sh >"$SEC_REPORT_DIR/out"
[ "$(grep -c '^| critical |.*test-a' "$SEC_REPORT_DIR/out")" = 1 ]
grep '^| critical |.*test-a' "$SEC_REPORT_DIR/out" >"$SEC_REPORT_DIR/row"
grep -Fq '| Пакет | Установлено | Обновить до |' "$SEC_REPORT_DIR/out"
for item in '1 Critical' '1 High' '1.0' '1.1' 'a/requirements.txt' 'b/requirements.txt' '**1.4** (закроет 1 из 2)'; do
	grep -Fq "$item" "$SEC_REPORT_DIR/row" || { echo "Пропущено: $item"; exit 1; }
done
for item in 'c/requirements-dev.txt' osv-scanner pip-audit trivy-fs CVE-1 CVE-2; do
	grep -Fq "$item" "$SEC_REPORT_DIR/out" || exit 1
done
if grep -Eq 'CVE-|GHSA-|PYSEC-|[—–]' "$SEC_REPORT_DIR/row"; then exit 1; fi
[ "$(grep -c '^| CVE-' "$SEC_REPORT_DIR/out")" = 2 ]
if grep -Eq '[—–]' "$SEC_REPORT_DIR/out"; then exit 1; fi
if grep -q 'Medium' "$SEC_REPORT_DIR/row"; then exit 1; fi
[ "$(grep -c '^| critical |.*PyPI' "$SEC_REPORT_DIR/out")" = 1 ]
grep -q '| Secret |' "$SEC_REPORT_DIR/out"
grep -q '| Config |' "$SEC_REPORT_DIR/out"

normalize trivy-fs <<'JSON'
{"Results":[{"Target":"package-lock.json","Type":"npm","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"1.0","VulnerabilityID":"CVE-1","Severity":"HIGH"}]}]}
JSON
sh ci/summary.sh >"$SEC_REPORT_DIR/out"
grep -q '| medium |.*PyPI: test-a' "$SEC_REPORT_DIR/out"
grep -q '| high |.*npm: test-a' "$SEC_REPORT_DIR/out"
[ "$(grep -c '^| [a-z]* |.*test-a' "$SEC_REPORT_DIR/out")" = 2 ]

check_row() {
	sh ci/summary.sh >"$SEC_REPORT_DIR/out"
	grep '^| critical |.*test-a' "$SEC_REPORT_DIR/out" >"$SEC_REPORT_DIR/row"
	[ "$(wc -l <"$SEC_REPORT_DIR/row")" -eq 1 ]
	for item in "$@"; do
		grep -Fq "$item" "$SEC_REPORT_DIR/row" || { echo "Пропущено: $item"; cat "$SEC_REPORT_DIR/row"; exit 1; }
	done
}

normalize trivy-fs <<'JSON'
{"Results":[{"Target":"b/requirements.txt","Type":"pip","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"1.1","VulnerabilityID":"CVE-2","FixedVersion":"1.4, 2.3","Severity":"CRITICAL"}]}]}
JSON
check_row '**1.4**' '1 Critical, 1 Medium'

normalize trivy-fs <<'JSON'
{"Results":[{"Target":"b/requirements.txt","Type":"pip","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"1.3","VulnerabilityID":"CVE-2","FixedVersion":"1.10, 2.3","Severity":"CRITICAL"}]},
  {"Target":"d/requirements.txt","Type":"pip","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"2.2","VulnerabilityID":"CVE-2","FixedVersion":"1.10, 2.3","Severity":"HIGH"}]}]}
JSON
check_row '**1.10**<br>**2.3**' 'd/requirements.txt'

normalize trivy-fs <<'JSON'
{"Results":[{"Target":"b/requirements.txt","Type":"pip","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"1.3","VulnerabilityID":"CVE-2","FixedVersion":"1.4","Severity":"CRITICAL"},
  {"PkgName":"test-a","InstalledVersion":"1.3","VulnerabilityID":"CVE-3","Severity":"HIGH"},
  {"PkgName":"test-a","InstalledVersion":"1.3","VulnerabilityID":"CVE-4","Status":"will_not_fix","Severity":"HIGH"},
  {"PkgName":"test-a","InstalledVersion":"1.3","VulnerabilityID":"CVE-5","FixedVersion":"1.1","Severity":"HIGH"}]}]}
JSON
check_row '**1.4** (закроет 2 из 5)'
grep -Fq '| CVE-3 |  | Подходящая версия неизвестна' "$SEC_REPORT_DIR/out"
grep -Fq '| CVE-5 |  | Подходящая версия неизвестна' "$SEC_REPORT_DIR/out"
grep -Fq '| CVE-4 |  | Исправления нет' "$SEC_REPORT_DIR/out"
if grep -q 'до 1.1' "$SEC_REPORT_DIR/out"; then exit 1; fi

normalize osv-scanner <<'JSON'
{"results":[{"source":{"path":"/src/a/requirements.txt"},"packages":[{
  "package":{"name":"test-a","version":"1.0","ecosystem":"PyPI"},
  "groups":[{"ids":["CVE-1"],"max_severity":"5.0"}],
  "vulnerabilities":[{"id":"CVE-1","aliases":["GHSA-a"],"affected":[{
    "package":{"name":"Test_A","ecosystem":"PyPI"},
    "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2"},{"introduced":"1.3"},{"fixed":"1.6"}]}],
    "versions":["1.4"]}]}]
}]}]}
JSON
normalize trivy-fs <<'JSON'
{"Results":[{"Target":"b/requirements.txt","Type":"pip","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"1.1","VulnerabilityID":"CVE-2","FixedVersion":"1.4","Severity":"CRITICAL"}]}]}
JSON
check_row '**1.6**' '1 Critical, 1 Medium'

# Проверяем тело комментария без запроса к GitHub.
cat >"$SEC_REPORT_DIR/curl" <<'STUB'
#!/bin/sh
case "$*" in
	*per_page*) echo '[]' ;;
	*) while [ "$#" -gt 0 ] && [ "$1" != -d ]; do shift; done
	   [ "$#" -ge 2 ] || exit 1
	   printf '%s' "$2" >"$SEC_REPORT_DIR/comment.json"
	   printf 201 ;;
esac
STUB
chmod +x "$SEC_REPORT_DIR/curl"
check_comment() {
	PATH="$SEC_REPORT_DIR:$PATH" GITHUB_REPOSITORY=local/test GITHUB_TOKEN=test PR_NUMBER=1 \
		sh ci/pr-comment.sh "$SEC_REPORT_DIR/out"
	jq -j '.body' "$SEC_REPORT_DIR/comment.json" | cmp - "$SEC_REPORT_DIR/out"
}
check_comment

normalize trivy-fs <<'JSON'
{"Results":[{"Target":"package-lock.json","Type":"npm","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"1.0.0","VulnerabilityID":"CVE-7","FixedVersion":"1.4.0-rc.2, 1.4.0","Severity":"CRITICAL"},
  {"PkgName":"test-a","InstalledVersion":"1.0.0","VulnerabilityID":"CVE-8","FixedVersion":"1.4.0-rc.10, 1.4.0","Severity":"HIGH"}]}]}
JSON
check_row '**1.4.0**' '1 Critical, 1 High'

normalize trivy-fs <<'JSON'
{"Results":[{"Target":"b/requirements.txt","Type":"pip","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"1.0","VulnerabilityID":"CVE-2","FixedVersion":"1.4","Severity":"CRITICAL"}]}]}
JSON
jq '.[0].dependency.fixes = ["1.2"] | .[0].dependency.ranges[0] |= map(select(.fixed != "1.6"))' "$SEC_REPORT_DIR/osv-scanner.norm.json" >"$SEC_REPORT_DIR/tmp"
mv "$SEC_REPORT_DIR/tmp" "$SEC_REPORT_DIR/osv-scanner.norm.json"
check_row 'Проверить вручную' 'Версия 1.4 остаётся уязвимой'
grep -Fq '| CVE-1 |' "$SEC_REPORT_DIR/out"
grep -Fq 'Версия 1.4 остаётся уязвимой' "$SEC_REPORT_DIR/out"
grep -Fq '| CVE-2 |  | Исправление только для этой находки: 1.4' "$SEC_REPORT_DIR/out"
if grep -q 'Обновить до' "$SEC_REPORT_DIR/row"; then exit 1; fi

# Дубли не занимают места в таблице. Один ID в двух пакетах входит в общий итог один раз.
rm "$SEC_REPORT_DIR"/*.norm.json
jq -n '
	def dep($name; $id; $severity):
		{tool:"trivy-fs",category:"deps",severity:$severity,file:"lock",line:0,
		 dependency:{name:$name,ecosystem:"npm",version:"1.0.0",ids:[$id],fixes:["1.2.0"]}};
	[range(20) | dep("first"; "CVE-A"; "critical")] +
	[dep("second"; "CVE-B"; "high"), dep("first"; "CVE-C"; "low"),
	 dep("third"; "CVE-A"; "medium"), dep("fourth"; "CVE-C"; "low"),
	 {tool:"bandit",category:"sast",severity:"medium",rule:"B101",title:"Assert",file:"a.py",line:2}]' \
	>"$SEC_REPORT_DIR/trivy-fs.norm.json"

SEC_SUMMARY_TOP=2 sh ci/summary.sh >"$SEC_REPORT_DIR/out"
grep -Fq '| Пакеты | 4 | 1 | 1 | 1 | 1 | 0 |' "$SEC_REPORT_DIR/out"
grep -Fq '| Уникальные уязвимости | 3 | 1 | 1 | 0 | 1 | 0 |' "$SEC_REPORT_DIR/out"
grep -q '^| critical |.*npm: first.*1 Critical, 1 Low' "$SEC_REPORT_DIR/out"
grep -q '^| high |.*npm: second' "$SEC_REPORT_DIR/out"
grep -Fq '…и ещё 2.' "$SEC_REPORT_DIR/out"
check_comment

# Ограничение вывода не меняет ни отчёты, ни решение о блокировке.
cp "$SEC_REPORT_DIR/trivy-fs.norm.json" "$SEC_REPORT_DIR/before"
gate_result() {
	SEC_SRC="$SEC_REPORT_DIR" SEC_FAIL_ON=critical SEC_DEPS_FAIL_ON=critical \
		sh ci/gate.sh >"$SEC_REPORT_DIR/gate" 2>&1 || return $?
}
if gate_result; then exit 1; else [ "$?" -eq 1 ]; fi
grep -q 'trivy-fs.*critical: 20' "$SEC_REPORT_DIR/gate"
cp "$SEC_REPORT_DIR/gate" "$SEC_REPORT_DIR/before-gate"
SEC_SUMMARY_TOP=5 sh ci/summary.sh >"$SEC_REPORT_DIR/out"
grep -q '| Assert |' "$SEC_REPORT_DIR/out"
grep -q '^| medium |.*npm: third' "$SEC_REPORT_DIR/out"
if grep -Eq 'npm: fourth|…и ещё' "$SEC_REPORT_DIR/out"; then exit 1; fi
cmp "$SEC_REPORT_DIR/before" "$SEC_REPORT_DIR/trivy-fs.norm.json"
gate_result && exit 1
cmp "$SEC_REPORT_DIR/before-gate" "$SEC_REPORT_DIR/gate"
SEC_FAIL_ON=none SEC_DEPS_FAIL_ON=none SEC_SAST_FAIL_ON=none sh ci/gate.sh 2>"$SEC_REPORT_DIR/gate"

SEC_SUMMARY_TOP=0 sh ci/summary.sh >"$SEC_REPORT_DIR/out"
grep -Fq '…и ещё 4.' "$SEC_REPORT_DIR/out"
if grep -q '^| critical |' "$SEC_REPORT_DIR/out"; then exit 1; fi

# Только другой пакет содержит явную связь GHSA с CVE.
jq '.[0] as $base | . + [
	($base | .dependency.ids = ["GHSA-1"] | .severity = "medium"),
	($base | .dependency.name = "third" | .dependency.ids = ["GHSA-1","CVE-A"] | .severity = "medium")
]' "$SEC_REPORT_DIR/before" >"$SEC_REPORT_DIR/trivy-fs.norm.json"
sh ci/summary.sh >"$SEC_REPORT_DIR/out"
grep -Fq '| Уникальные уязвимости | 3 | 1 | 1 | 0 | 1 | 0 |' "$SEC_REPORT_DIR/out"
grep -q '^| critical |.*npm: first.*1 Critical, 1 Low' "$SEC_REPORT_DIR/out"
