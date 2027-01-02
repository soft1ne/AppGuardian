package scan

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

func contractsID() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// reports charge les rapports réels des outils épinglés (fixture SYNTHETIC).
func reports(t *testing.T) sandbox.Result {
	t.Helper()
	r := sandbox.Result{Profile: sandbox.SourceStandard, Warnings: []string{}, Database: &sandbox.Database{ID: "trivy-db-20261231T000000Z", UpdatedAt: time.Now()}}
	for _, name := range []string{"syft", "trivy", "gitleaks"} {
		raw, err := os.ReadFile("testdata/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		r.Tools = append(r.Tools, sandbox.Tool{Name: name, Version: "1", Status: sandbox.OK, Report: raw})
	}
	return r
}

var locked = []string{"package.json", "package-lock.json", "composer.json", "composer.lock", "config.py"}

// lines valide chaque ligne contre le contrat.
func lines(t *testing.T, raw []byte) (components []Component, findings []Finding) {
	t.Helper()
	for i, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if err := contracts.Validate("results/inventory-line.v1.json", line); err != nil {
			t.Errorf("ligne %d hors contrat : %v\n%s", i, err, line)
		}
		var c Component
		_ = json.Unmarshal(line, &c)
		switch c.Kind {
		case "component":
			components = append(components, c)
		case "finding":
			var f Finding
			_ = json.Unmarshal(line, &f)
			findings = append(findings, f)
		default:
			if i != 0 {
				t.Error("en-tête mal placé")
			}
		}
	}
	return components, findings
}

type output struct {
	Result
	components      []Component
	findings        []Finding
	inventory, sbom []byte
}

func normalize(t *testing.T, paths, warnings []string, in sandbox.Result) output {
	t.Helper()
	dir := t.TempDir()
	in.Profile = sandbox.SourceStandard
	f := Fetched{Commit: "0123456789abcdef0123456789abcdef01234567", CapturedAt: time.Now(), Warnings: warnings}
	f.Covered, f.Unsupported = ecosystems(paths)
	f.Locks, _ = lockfiles(paths)
	r, hasBOM, _, err := Normalize(f, in, dir, 20<<20)
	if err != nil {
		t.Fatal(err)
	}
	o := output{Result: r}
	o.inventory, _ = os.ReadFile(filepath.Join(dir, inventoryFile))
	o.sbom, _ = os.ReadFile(filepath.Join(dir, sbomFile))
	if hasBOM != (len(o.sbom) > 0) {
		t.Error("SBOM annoncé à tort")
	}
	o.components, o.findings = lines(t, o.inventory)
	if r.Counts.Components != len(o.components) || r.Counts.Findings != len(o.findings) {
		t.Error("décompte faux")
	}
	r.Artifacts = Artifacts{Inventory: "01800000-0000-7000-8000-00000000000a"}
	raw, _ := json.Marshal(r)
	if err := contracts.Validate("results/scan-result.v2.json", raw); err != nil {
		t.Errorf("hors contrat : %v", err)
	}
	return o
}

func TestRealReports(t *testing.T) {
	r := normalize(t, locked, nil, reports(t))
	if len(r.sbom) == 0 || len(r.findings) != 24 {
		t.Errorf("%d constats", len(r.findings))
	}
	for _, s := range r.Scanners[:3] {
		if s.Status != complete {
			t.Error(s)
		}
	}
	lodash := slices.IndexFunc(r.findings, func(f Finding) bool { return f.RuleID == "CVE-2020-8203" })
	if lodash < 0 || r.findings[lodash].Component.PURL != "pkg:npm/lodash@4.17.15" || r.findings[lodash].Location != "package-lock.json" || r.findings[lodash].Severity != "high" ||
		!slices.Equal(r.findings[lodash].Aliases, []string{"GHSA-p6mc-m468-83gw"}) || !slices.Equal(r.findings[lodash].FixedVersions, []string{"4.17.19"}) {
		t.Error("constat lodash")
	}
	if !slices.ContainsFunc(r.components, func(c Component) bool {
		return c.Ecosystem == "npm" && c.Name == "lodash" && c.Version == "4.17.15" && slices.Equal(c.Locations, []string{"package-lock.json"})
	}) {
		t.Error("composant lodash", r.components)
	}
	secret := r.findings[len(r.findings)-1]
	if secret.Class != "secret" || secret.Location != "config.py" || secret.Line != 1 {
		t.Error(secret)
	}
}

// AC-15 : un secret placé dans un champ recopié par les outils ne sort pas de la zone.
func TestCredentialsCopiedByToolsAreRemoved(t *testing.T) {
	in := reports(t)
	canary := "glpat-" + contractsID()[:24]
	add := `[{"bom-ref":"x?vcs_url=https://u:` + canary + `@h/","type":"library","name":"interne","version":"git+https://u:` + canary + `@h/i.git#1","purl":"pkg:npm/interne@1.0.0?download_url=https://u:` + canary + `@h/i.tgz","licenses":[{"license":{"name":"` + canary + `"}}],"properties":[{"name":"syft:metadata:resolved","value":"https://u:` + canary + `@h/"},{"name":"syft:location:0:path","value":"/x/` + canary + `.lock"}]},
		{"bom-ref":"y","type":"library","name":"sans-purl","version":"git+https://u:` + canary + `@h/i.git#1"},`
	// Le premier « components » décrit l'outil ; celui du dépôt est à la racine du document.
	var document map[string]json.RawMessage
	_ = json.Unmarshal(in.Tools[0].Report, &document)
	document["components"] = json.RawMessage(add + string(bytes.TrimSpace(document["components"])[1:]))
	in.Tools[0].Report, _ = json.Marshal(document)
	if !bytes.Contains(in.Tools[0].Report, []byte(canary)) {
		t.Fatal("canary non placé")
	}
	r := normalize(t, locked, nil, in)
	raw, _ := json.Marshal(r.Result)
	if all := string(raw) + string(r.inventory) + string(r.sbom); strings.Contains(all, canary) || r.Scanners[0].Status != complete {
		t.Error("secret recopié", r.Scanners[0])
	}
	if !slices.ContainsFunc(r.components, func(c Component) bool { return c.Name == "interne" && c.PURL == "pkg:npm/interne@1.0.0" }) || !slices.Contains(r.Warnings, "sensitive_value_redacted") {
		t.Error("composant perdu ou non signalé", r.Warnings)
	}
}

func TestPlatforms(t *testing.T) {
	var p platforms
	for name, content := range map[string]string{
		"package.json": `{"engines":{"node":">=22 <25"}}`, "composer.json": `{"require":{"php":"^8.4"}}`, "svc/go.mod": "module x\n\ngo 1.27.0\n", ".nvmrc": "v22.1.0\n",
		"Dockerfile": "ARG NODE=node:22-alpine\nFROM ${NODE} AS build\nFROM --platform=linux/amd64 php:8.4-fpm@sha256:" + strings.Repeat("a", 64) + "\nFROM build\nFROM $INCONNU\nFROM scratch\nFROM registre.invalid:5000/base\n",
		"b/.nvmrc":   "$(touch /tmp/x)", "bad/package.json": "{", "autre/composer.json": `{"require":[]}`,
	} {
		if !p.Wants(name) {
			t.Error("non demandé", name)
		}
		p.Inspect(name, []byte(content))
	}
	var got []string
	for _, c := range p.list {
		got = append(got, c.Ecosystem+" "+c.Name+" "+c.Version)
	}
	slices.Sort(got)
	want := []string{"oci $INCONNU unresolved", "oci node 22-alpine", "oci php 8.4-fpm@sha256:" + strings.Repeat("a", 64), "oci registre.invalid:5000/base latest",
		"runtime go 1.27.0", "runtime node >=22 <25", "runtime node v22.1.0", "runtime php ^8.4"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestOversizedInventoryIsRefusedNotTruncated(t *testing.T) {
	in := reports(t)
	in.Profile = sandbox.SourceStandard
	_, _, _, err := Normalize(Fetched{Commit: strings.Repeat("a", 40), Covered: []string{}, Unsupported: []string{}}, in, t.TempDir(), 2000)
	var e *policy.Error
	if !errors.As(err, &e) || e.Code != "LIMIT_EXCEEDED" {
		t.Error(err)
	}
}

// AC-10 : aucune panne ne ressemble à une absence de constat.
func TestFailuresAreNeverClean(t *testing.T) {
	change := func(name string, f func(*sandbox.Tool)) sandbox.Result {
		r := reports(t)
		for i := range r.Tools {
			if r.Tools[i].Name == name {
				f(&r.Tools[i])
			}
		}
		return r
	}
	report := func(s string) func(*sandbox.Tool) { return func(x *sandbox.Tool) { x.Report = []byte(s) } }
	failure := func(s string) func(*sandbox.Tool) {
		return func(x *sandbox.Tool) { x.Status, x.Report = s, nil }
	}
	trivyReport := string(reports(t).Tools[1].Report)
	leaks := string(reports(t).Tools[2].Report)
	for name, c := range map[string]struct {
		tool, code string
		in         sandbox.Result
	}{
		"délai":                      {"trivy", "SCANNER_TIMEOUT", change("trivy", failure(sandbox.Timeout))},
		"panne":                      {"gitleaks", "SCANNER_FAILED", change("gitleaks", failure(sandbox.Failed))},
		"état inconnu":               {"gitleaks", "SCANNER_FAILED", change("gitleaks", failure("nouveau"))},
		"sans base":                  {"trivy", "KNOWLEDGE_MISSING", change("trivy", failure(sandbox.NoDatabase))},
		"rapport trop gros":          {"syft", "LIMIT_EXCEEDED", change("syft", failure(sandbox.OutputLimit))},
		"trivy : objet vide":         {"trivy", ReportInvalid, change("trivy", report(`{}`))},
		"trivy : autre version":      {"trivy", ReportInvalid, change("trivy", report(`{"SchemaVersion":3,"ArtifactType":"filesystem"}`))},
		"trivy : identité manquante": {"trivy", ReportInvalid, change("trivy", report(string(bytes.Replace([]byte(trivyReport), []byte(`"PkgName": "lodash"`), []byte(`"PkgName": ""`), 1))))},
		"gitleaks : null":            {"gitleaks", ReportInvalid, change("gitleaks", report(`null`))},
		"gitleaks : secret en clair": {"gitleaks", ReportInvalid, change("gitleaks", report(string(bytes.Replace([]byte(leaks), []byte(`"Secret": "REDACTED"`), []byte(`"Secret": "SYNTHETIC"`), 1))))},
		"syft : autre format":        {"syft", ReportInvalid, change("syft", report(`{"bomFormat":"SPDX"}`))},
		"outil absent":               {"gitleaks", "SCANNER_MISSING", func() sandbox.Result { r := reports(t); r.Tools = r.Tools[:2]; return r }()},
	} {
		r := normalize(t, locked, nil, c.in)
		i := slices.IndexFunc(r.Scanners, func(s Scanner) bool { return s.Name == c.tool })
		if s := r.Scanners[i]; s.Status != failed || s.ErrorCode != c.code || !slices.Contains(r.Warnings, c.tool+"_not_completed") {
			t.Errorf("%s : %+v", name, s)
		}
	}
	r := normalize(t, nil, nil, sandbox.Result{})
	if len(r.Scanners) != 4 || slices.ContainsFunc(r.Scanners, func(s Scanner) bool { return s.Status == complete || s.Status == partial }) {
		t.Error("aucun outil :", r.Scanners)
	}
	stale := reports(t)
	stale.Database.Stale = true
	if r := normalize(t, locked, nil, stale); r.Scanners[1].Status != partial || !slices.Contains(r.Warnings, "knowledge_stale") {
		t.Error("base périmée présentée comme complète")
	}
	// Un verrou que Trivy et Syft ont ignoré sans erreur.
	if r := normalize(t, append([]string{"b/package-lock.json"}, locked...), nil, reports(t)); r.Scanners[0].Status != partial || r.Scanners[1].Status != partial || r.Scanners[2].Status != complete || !slices.Contains(r.Warnings, "lockfile_not_analysed") {
		t.Error("verrou ignoré présenté comme analysé", r.Scanners)
	}
	if r := normalize(t, locked, []string{"submodule_skipped"}, reports(t)); r.Scanners[2].Status != partial {
		t.Error("contenu manquant non signalé")
	}
}

func TestEcosystemCoverage(t *testing.T) {
	for _, c := range []struct{ paths, covered, unsupported []string }{
		{locked, []string{"composer", "npm"}, nil},
		{[]string{"package.json"}, nil, []string{"npm"}},
		{[]string{"yarn.lock", "packages/a/package.json"}, []string{"npm"}, nil}, // espace de travail
		{[]string{"a/package-lock.json", "b/package.json"}, []string{"npm"}, []string{"npm"}},
		{[]string{"pom.xml", "go.mod"}, []string{"golang"}, []string{"maven"}},
		{[]string{"src/App.csproj"}, nil, []string{"nuget"}},
		{[]string{"src/App.csproj", "src/packages.lock.json"}, []string{"nuget"}, nil},
		{[]string{"README.md"}, nil, nil},
	} {
		covered, unsupported := ecosystems(c.paths)
		if !slices.Equal(covered, c.covered) || !slices.Equal(unsupported, c.unsupported) {
			t.Errorf("%v : %v %v", c.paths, covered, unsupported)
		}
	}
}
