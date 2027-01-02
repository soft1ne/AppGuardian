package scan

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/api"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// Les fixtures sont de vrais documents de Syft 1.58.0 et Trivy 0.77.0, réduits à quelques paquets. Les rapports *.report.json viennent
// du vrai Trivy : TRIVY=… TRIVY_DB_DIR=… les régénère.
func evaluated(t *testing.T, name string) (Evaluation, []Component, []Finding) {
	t.Helper()
	document, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var archive bytes.Buffer
	p, err := Prepare(document, dir, false, &archive)
	if err != nil {
		t.Fatal(err)
	}
	golden := "testdata/" + strings.TrimSuffix(name, ".json") + ".report.json"
	if os.Getenv("TRIVY") != "" {
		writeGolden(t, golden, trivySBOM(t, archive.Bytes()))
	}
	report, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	return evaluateReport(t, p, dir, sandbox.Tool{Name: "trivy", Version: "0.77.0", Status: sandbox.OK, Report: report})
}

// writeGolden garde les champs lus et trois failles par paquet.
func writeGolden(t *testing.T, path string, raw []byte) {
	t.Helper()
	var d trivyReport
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	for i := range d.Results {
		seen := map[string]int{}
		d.Results[i].Vulnerabilities = slices.DeleteFunc(d.Results[i].Vulnerabilities, func(v trivyVulnerability) bool {
			seen[v.PkgIdentifier.BOMRef]++
			return seen[v.PkgIdentifier.BOMRef] > 3
		})
	}
	out, _ := json.MarshalIndent(d, "", " ")
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func evaluateReport(t *testing.T, p Prepared, dir string, tool sandbox.Tool) (Evaluation, []Component, []Finding) {
	t.Helper()
	e, err := Evaluate(p, sandbox.Result{Profile: sandbox.SBOMRescan, Database: &sandbox.Database{ID: "trivy-db-x", UpdatedAt: time.Now()}, Tools: []sandbox.Tool{tool}}, dir, 20<<20)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, inventoryFile))
	components, findings := lines(t, raw)
	if e.Counts != (Counts{len(components), len(findings)}) {
		t.Error("comptes faux", e.Counts)
	}
	e.SHA256, e.Artifacts.Inventory = strings.Repeat("a", 64), "01800000-0000-7000-8000-000000000001"
	full, _ := json.Marshal(e)
	if err := contracts.Validate("results/sbom-evaluation.v1.json", full); err != nil {
		t.Error("évaluation hors contrat", err)
	}
	return e, components, findings
}

func packages(findings []Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, f.Component.Name+"@"+f.Component.Version)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Les failles du système sont publiées pour le paquet source : « passwd » et « login.defs » viennent de « shadow ».
func TestSystemPackagesKeepTheirSourcePackageWhateverTheGenerator(t *testing.T) {
	var identities [2][]string
	for i, tool := range []string{"syft", "trivy"} {
		e, components, findings := evaluated(t, "sbom-debian."+tool+".json")
		if g := e.Document.Generator; g == nil || g.Name != tool || *e.Document.System != (System{"debian", "13.8"}) {
			t.Error(tool, e.Document)
		}
		if got := slices.Contains(e.Conversions, systemSourcePackage); got != (tool == "syft") {
			t.Error(tool, "conversion déclarée à tort ou tue", e.Conversions)
		}
		identities[i] = packages(findings)
		for _, want := range []string{"debian/passwd@1:4.17.5-0+deb13u1", "debian/login.defs@1:4.17.5-0+deb13u1", "debian/bsdutils@1:2.41.5-0+deb13u1"} {
			if !slices.Contains(identities[i], want) {
				t.Errorf("%s : %s perdu : %v", tool, want, identities[i])
			}
		}
		if !slices.ContainsFunc(components, func(c Component) bool { return c.Type == "platform" && c.Name == "debian" && c.Version == "13.8" }) {
			t.Error(tool, "système absent de l'inventaire")
		}
		deb := e.Ecosystems[slices.IndexFunc(e.Ecosystems, func(c EcosystemCount) bool { return c.Ecosystem == "deb" })]
		if deb.NotEvaluated != 0 {
			t.Error(tool, deb)
		}
		if tool == "syft" {
			// Un exécutable hors paquets est connu, daté, mais ses failles ne sont pas évaluées : c'est dit.
			generic := e.Ecosystems[slices.IndexFunc(e.Ecosystems, func(c EcosystemCount) bool { return c.Ecosystem == "generic" })]
			if generic.NotEvaluated != generic.Packages || !slices.Equal(generic.Reasons, []string{"package_not_recognised"}) {
				t.Error("exécutable présenté comme évalué", generic)
			}
			if !slices.ContainsFunc(components, func(c Component) bool {
				return c.Type == "platform" && c.Name == "php" && strings.HasPrefix(c.Version, "8.4.")
			}) {
				t.Error("PHP absent des socles")
			}
		}
	}
	if !slices.Equal(identities[0], identities[1]) {
		t.Errorf("un même paquet a deux identités :\n%v\n%v", identities[0], identities[1])
	}
}

// changedetection.io : 1 faille sous le nom normalisé, les autres sous le nom à point.
func TestPythonNamesAreEvaluatedUnderEveryEquivalentForm(t *testing.T) {
	e, components, findings := evaluated(t, "sbom-python.syft.json")
	forms := 0
	for _, f := range findings {
		if f.Component.Name != "changedetection-io" && f.Component.Name != "zope-interface" {
			t.Error("forme étrangère à l'inventaire", f.Component)
		}
		forms++
	}
	if forms < 4 || !slices.Equal(e.Conversions, []string{pythonNameForms}) || len(components) != 2 || e.Ecosystems[0].NotEvaluated != 0 {
		t.Error(forms, e.Conversions, components, e.Ecosystems)
	}
	if names, complete := pythonNames("a-b-c"); !complete || !slices.Equal(names, []string{"a-b-c", "a.b-c", "a-b.c", "a.b.c"}) {
		t.Error(names)
	}
	if names, complete := pythonNames(strings.Repeat("a-", 40) + "b"); complete || len(names) > 3 {
		t.Error("nombre de formes non borné", len(names))
	}
	for _, purl := range []string{"pkg:pypi/zope.interface@5", "pkg:pypi/Zope_Interface@5", "pkg:pypi/zope-interface@5"} {
		if _, name, _, canonical, _ := identity(purl); name != "zope-interface" || canonical != "pkg:pypi/zope-interface@5" {
			t.Error(purl, name, canonical)
		}
	}
}

func prepare(t *testing.T, document string) (Prepared, string, string, error) {
	t.Helper()
	dir := t.TempDir()
	var out bytes.Buffer
	p, err := Prepare([]byte(document), dir, false, &out)
	r := tar.NewReader(&out)
	var reduced []byte
	if _, e := r.Next(); e == nil {
		reduced, _ = io.ReadAll(r)
	}
	return p, string(reduced), dir, err
}

func TestInvalidDocumentsAreRefusedWithACause(t *testing.T) {
	for document, code := range map[string]string{
		"": "SBOM_INVALID", "[]": "SBOM_INVALID", "{}": "SBOM_INVALID", "<bom/>": "SBOM_INVALID", `{"bomFormat":"CycloneDX"}`: "SBOM_INVALID", `{"bomFormat":"CycloneDX","specVersion":"../x"}`: "SBOM_INVALID",
		`{"bomFormat":"CycloneDX","specVersion":"1.6","components":"x"}`: "SBOM_INVALID",
		`{"spdxVersion":"SPDX-2.3"}`:                                     "SBOM_UNSUPPORTED", `{"bomFormat":"CycloneDX","specVersion":"1.2"}`: "SBOM_UNSUPPORTED", `{"bomFormat":"CycloneDX","specVersion":"2.0"}`: "SBOM_INVALID",
	} {
		_, _, _, err := prepare(t, document)
		var e *policy.Error
		if !errors.As(err, &e) || e.Code != code || e.Retryable {
			t.Errorf("%s : %v", document, err)
		}
	}
}

func TestAHostileDocumentIsReducedToKnownFields(t *testing.T) {
	secret := "glpat-" + strings.ReplaceAll(contractsID(), "-", "")[:20]
	p, reduced, dir, err := prepare(t, `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":[{"name":"autre","version":"1"},{"name":"Syft","version":"v9"}],
		"component":{"type":"container","name":"app","version":"sha256:`+strings.Repeat("a", 64)+`","properties":[{"name":"aquasecurity:trivy:RepoDigest","value":"app@sha256:`+strings.Repeat("b", 64)+`"}]}},
		"externalReferences":[{"url":"https://evil.example"}],
		"components":[
		{"type":"operating-system","name":"debian","version":"13"},{"type":"operating-system","name":"alpine","version":"3.20"},
		{"type":"library","name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15?download_url=https://x:`+secret+`@evil.example","components":[{"type":"library","name":"imbriqué","version":"1","purl":"pkg:npm/imbrique@1"}]},
		{"type":"library","name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15","properties":[{"name":"syft:location:0:path","value":"/app/x"}]},
		{"type":"library","name":"sans-version","purl":"pkg:npm/sans-version"},
		{"type":"library","name":"sans-purl","version":"1"},
		{"type":"library","name":"","version":"1"},
		{"type":"library","name":"inconnu","version":"1","purl":"pkg:deb/debian/inconnu@1?upstream=$(id)"},
		{"type":"file","name":"/etc/shadow"},{"type":"application","name":"package-lock.json"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(reduced, "evil") || strings.Contains(reduced, secret) || strings.Contains(reduced, "$(id)") || strings.Contains(reduced, "shadow") {
		t.Error("contenu non prévu transmis à Trivy", reduced)
	}
	if p.Document.System != nil || p.Document.Subject.Digest != nil || p.Document.Generator.Name != "syft" || p.Unreadable != 1 {
		t.Errorf("ambiguïté tranchée au hasard : %+v %+v", p, p.Document)
	}
	if !slices.Contains(p.Warnings, "several_systems") || !slices.Contains(p.Warnings, "subject_ambiguous") {
		t.Error(p.Warnings)
	}
	// Trivy ne reconnaît que lodash : tout le reste est compté comme non évalué, avec son motif.
	report := `{"SchemaVersion":2,"ArtifactType":"cyclonedx","Results":[{"Packages":[{"Identifier":{"BOMRef":"c0"}}]}]}`
	e, components, _ := evaluateReport(t, p, dir, sandbox.Tool{Name: "trivy", Version: "0.77.0", Status: sandbox.OK, Report: []byte(report)})
	got, _ := json.Marshal(e.Ecosystems)
	want := `[{"ecosystem":"deb","packages":1,"not_evaluated":1,"reasons":["source_package_unknown"]},{"ecosystem":"generic","packages":1,"not_evaluated":1,"reasons":["identity_unreadable"]},` +
		`{"ecosystem":"npm","packages":3,"not_evaluated":2,"reasons":["package_not_recognised","version_missing"]},{"ecosystem":"unknown","packages":1,"not_evaluated":1,"reasons":["identity_unreadable"]}]`
	if string(got) != want || components[0].Name != "lodash" || !slices.Equal(components[0].Locations, []string{"app/x"}) {
		t.Errorf("%s\n%s\n%v", got, want, components)
	}
}

func TestAFailedToolIsNotACleanEvaluation(t *testing.T) {
	document, _ := os.ReadFile("testdata/sbom-debian.syft.json")
	for name, tool := range map[string]sandbox.Tool{
		"SCANNER_TIMEOUT":   {Name: "trivy", Status: sandbox.Timeout},
		"KNOWLEDGE_MISSING": {Name: "trivy", Status: sandbox.NoDatabase},
		"SCANNER_MISSING":   {Name: "syft", Status: sandbox.OK, Report: []byte("{}")},
		ReportInvalid:       {Name: "trivy", Status: sandbox.OK, Report: []byte(`{"SchemaVersion":2,"ArtifactType":"filesystem"}`)},
	} {
		p, _, dir, err := prepare(t, string(document))
		if err != nil {
			t.Fatal(err)
		}
		tool.Version = "1"
		e, _, findings := evaluateReport(t, p, dir, tool)
		if e.Scanner.Status != failed || e.Scanner.ErrorCode != name || len(findings) != 0 {
			t.Error(name, e.Scanner)
		}
		for _, c := range e.Ecosystems {
			if c.NotEvaluated != c.Packages {
				t.Error(name, "paquets présentés comme évalués", c)
			}
		}
	}
	// Une référence que nous n'avons pas émise rend tout le rapport inutilisable.
	p, _, dir, _ := prepare(t, string(document))
	e, _, _ := evaluateReport(t, p, dir, sandbox.Tool{Name: "trivy", Version: "1", Status: sandbox.OK, Report: []byte(`{"SchemaVersion":2,"ArtifactType":"cyclonedx","Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"x","InstalledVersion":"1","PkgIdentifier":{"BOMRef":"c999"}}]}]}`)})
	if e.Scanner.ErrorCode != ReportInvalid {
		t.Error(e.Scanner)
	}
}

// store sert une SBOM comme le ferait le serveur.
type store struct {
	uploads
	content []byte
}

func (s store) Download(_ context.Context, _ contracts.Ref, _, path, sum string, size int64) error {
	h := sha256.Sum256(s.content)
	if hex.EncodeToString(h[:]) != sum || int64(len(s.content)) != size {
		return api.ErrContent
	}
	return os.WriteFile(path, s.content, 0o600)
}

func rescanJob(content []byte, size int64) contracts.Job {
	h := sha256.Sum256(content)
	raw, _ := json.Marshal(map[string]any{"snapshot_id": "01800000-0000-7000-8000-000000000001", "sbom_artifact_id": "01800000-0000-7000-8000-000000000002", "sbom_sha256": hex.EncodeToString(h[:]), "sbom_size_bytes": size, "profile": sandbox.SBOMRescan, "knowledge_bundle_id": InstalledBundle})
	return contracts.Job{Type: "sbom.rescan", SchemaVersion: 2, Parameters: raw, Limits: contracts.Limits{MaxInputBytes: 20 << 20, MaxArtifactBytes: 20 << 20, CPUSeconds: 60}}
}

func TestRescanMission(t *testing.T) {
	document, _ := os.ReadFile("testdata/sbom-debian.syft.json")
	report, _ := os.ReadFile("testdata/sbom-debian.syft.report.json")
	l := newLauncher(t)
	l.result = sandbox.Result{Profile: sandbox.SBOMRescan, Database: l.result.Database, Warnings: []string{}, Tools: []sandbox.Tool{{Name: "trivy", Version: "0.77.0", Status: sandbox.OK, Report: report}}}
	f := newForge(t, func(dir string) { write(dir, "a", "a") })
	c := f.config(t, l.socket)
	up := uploads{}
	out, err := Rescan{c, store{up, document}}.Execute(context.Background(), rescanJob(document, int64(len(document))))
	if err != nil {
		t.Fatal(err)
	}
	o := out.(executor.Outcome)
	if len(o.ArtifactIDs) != 1 || len(up.findings(t)) == 0 || len(l.entries) != 1 || l.entries[sandbox.SBOMFile] == "" || f.gitCalls.Load() != 0 {
		t.Error(o.ArtifactIDs, l.entries)
	}
	if left, _ := filepath.Glob(filepath.Join(c.WorkDir, "mission-*")); len(left) != 0 {
		t.Error("fichiers laissés", left)
	}
	for name, run := range map[string]func() error{
		"TRANSIENT_STORAGE": func() error { // contenu remplacé entre la demande et la lecture
			_, err := Rescan{c, store{uploads{}, append([]byte(" "), document...)}}.Execute(context.Background(), rescanJob(document, int64(len(document))))
			return err
		},
		"SBOM_INVALID": func() error {
			_, err := Rescan{c, store{uploads{}, []byte("x")}}.Execute(context.Background(), rescanJob([]byte("x"), 1))
			return err
		},
		"LIMIT_EXCEEDED": func() error {
			_, err := Rescan{c, store{uploads{}, document}}.Execute(context.Background(), rescanJob(document, 21<<20))
			return err
		},
	} {
		var e *policy.Error
		if err := run(); !errors.As(err, &e) || e.Code != name {
			t.Error(name, err)
		}
	}
}

// L'analyse d'un dépôt Python ajoute les failles publiées sous l'autre forme du nom, sans doublon ; en cas de panne, la couverture baisse.
func TestPythonRepositoryIsCompleted(t *testing.T) {
	syftReport, _ := os.ReadFile("testdata/sbom-python.syft.json")
	second, _ := os.ReadFile("testdata/sbom-python.syft.report.json")
	direct := `{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Target":"poetry.lock","Type":"poetry","Packages":[]}]}`
	for _, broken := range []bool{false, true} {
		l := newLauncher(t)
		db := l.result.Database
		l.result.Tools[0].Report, l.result.Tools[1].Report = syftReport, []byte(direct)
		l.second = &sandbox.Result{Profile: sandbox.SBOMRescan, Database: db, Warnings: []string{}, Tools: []sandbox.Tool{{Name: "trivy", Version: "1", Status: sandbox.OK, Report: second}}}
		if broken {
			l.second.Tools[0].Status = sandbox.Timeout
		}
		f := newForge(t, func(dir string) { write(dir, "poetry.lock", "") })
		up := uploads{}
		out, err := Repository{f.config(t, l.socket), up}.Execute(context.Background(), job(t, f.config(t, l.socket), `{"project_key":"groupe/app","ref":"refs/heads/main"}`))
		if err != nil {
			t.Fatal(err)
		}
		r, _ := decode(t, out)
		cves := slices.DeleteFunc(up.findings(t), func(f Finding) bool { return f.Class != "cve" })
		if broken {
			if len(cves) != 0 || r.Scanners[1].Status != partial || !slices.Contains(r.Warnings, "python_names_not_evaluated") {
				t.Error("perte de couverture tue", r.Scanners[1], r.Warnings)
			}
			continue
		}
		if len(cves) < 4 || cves[0].Location != "poetry.lock" || r.Counts.Findings != len(up.findings(t)) || slices.Contains(r.Warnings, "python_names_not_evaluated") {
			t.Error(len(cves), cves, r.Counts, r.Warnings)
		}
	}
}
