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
jq -e '.[0].dependency == {name:"test-a",version:"1.1",ecosystem:"PyPI",ids:["CVE-1"],fixes:["1.4","2.3"]}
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
for item in '1 Critical' '1 High' '1.0' '1.1' 'a/requirements.txt' 'b/requirements.txt' 'c/requirements-dev.txt' osv-scanner pip-audit trivy-fs CVE-1 CVE-2; do
	grep -Fq "$item" "$SEC_REPORT_DIR/row" || { echo "Пропущено: $item"; exit 1; }
done
if grep -q 'Medium' "$SEC_REPORT_DIR/row"; then exit 1; fi
[ "$(grep -c 'PyPI' "$SEC_REPORT_DIR/out")" = 1 ]
grep -q '| Secret |' "$SEC_REPORT_DIR/out"
grep -q '| Config |' "$SEC_REPORT_DIR/out"

normalize trivy-fs <<'JSON'
{"Results":[{"Target":"package-lock.json","Type":"npm","Vulnerabilities":[
  {"PkgName":"test-a","InstalledVersion":"1.0","VulnerabilityID":"CVE-1","Severity":"HIGH"}]}]}
JSON
sh ci/summary.sh >"$SEC_REPORT_DIR/out"
grep -q '| medium |.*PyPI: test-a' "$SEC_REPORT_DIR/out"
grep -q '| high |.*npm: test-a' "$SEC_REPORT_DIR/out"
[ "$(grep -c 'test-a' "$SEC_REPORT_DIR/out")" = 2 ]
