package scan

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/contracts"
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

func normalize(t *testing.T, paths, warnings []string, in sandbox.Result) (Result, []byte) {
	t.Helper()
	r, sbom := Normalize("0123456789abcdef0123456789abcdef01234567", time.Now(), paths, warnings, in)
	raw, _ := json.Marshal(r)
	if err := contracts.Validate("results/scan-result.v1.json", raw); err != nil {
		t.Errorf("hors contrat : %v", err)
	}
	return r, sbom
}

func TestRealReports(t *testing.T) {
	r, sbom := normalize(t, locked, nil, reports(t))
	if len(sbom) == 0 || len(r.Findings) != 24 {
		t.Errorf("%d constats", len(r.Findings))
	}
	for _, s := range r.Scanners[:3] {
		if s.Status != complete {
			t.Error(s)
		}
	}
	lodash := slices.IndexFunc(r.Findings, func(f Finding) bool { return f.RuleID == "CVE-2020-8203" })
	if lodash < 0 || r.Findings[lodash].Component.PURL != "pkg:npm/lodash@4.17.15" || r.Findings[lodash].Location != "package-lock.json" || r.Findings[lodash].Severity != "high" ||
		!slices.Equal(r.Findings[lodash].Aliases, []string{"GHSA-p6mc-m468-83gw"}) || !slices.Equal(r.Findings[lodash].FixedVersions, []string{"4.17.19"}) {
		t.Error("constat lodash")
	}
	secret := r.Findings[len(r.Findings)-1]
	if secret.Class != "secret" || secret.Location != "config.py:1" {
		t.Error(secret)
	}
	// Sans catalogue de fins de support, le profil n'est jamais complet.
	if r.OverallStatus != partial {
		t.Error(r.OverallStatus)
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
		r, _ := normalize(t, locked, nil, c.in)
		i := slices.IndexFunc(r.Scanners, func(s Scanner) bool { return s.Name == c.tool })
		if s := r.Scanners[i]; s.Status != failed || s.ErrorCode != c.code || r.OverallStatus == complete || !slices.Contains(r.Warnings, c.tool+"_not_completed") {
			t.Errorf("%s : %+v %s", name, s, r.OverallStatus)
		}
	}
	r, _ := normalize(t, nil, nil, sandbox.Result{})
	if r.OverallStatus != failed || len(r.Scanners) != 4 {
		t.Error("aucun outil :", r.OverallStatus)
	}
	stale := reports(t)
	stale.Database.Stale = true
	if r, _ := normalize(t, locked, nil, stale); r.Scanners[1].Status != partial || !slices.Contains(r.Warnings, "knowledge_stale") {
		t.Error("base périmée présentée comme complète")
	}
	if r, _ := normalize(t, locked, []string{"submodule_skipped"}, reports(t)); r.Scanners[2].Status != partial {
		t.Error("contenu manquant non signalé")
	}
}

func TestEcosystemCoverage(t *testing.T) {
	for _, c := range []struct{ paths, covered, unsupported []string }{
		{locked, []string{"composer", "npm"}, nil},
		{[]string{"package.json"}, nil, []string{"npm"}},
		{[]string{"yarn.lock", "packages/a/package.json"}, []string{"npm"}, nil}, // espace de travail
		{[]string{"a/package-lock.json", "b/package.json"}, []string{"npm"}, []string{"npm"}},
		{[]string{"pom.xml", "go.mod"}, []string{"gomod"}, []string{"maven"}},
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
