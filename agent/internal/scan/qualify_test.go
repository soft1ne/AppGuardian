package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// TestQualification compare, image par image, l'analyse directe de Trivy et notre relecture d'une SBOM. C'est la preuve exigée avant
// d'ajouter une combinaison à Qualification.php. Dossier préparé par scripts/qualify-sbom.sh ; TRIVY et TRIVY_DB_DIR requis.
func TestQualification(t *testing.T) {
	dir := os.Getenv("GUARDIAN_QUALIFY")
	if dir == "" {
		t.Skip("GUARDIAN_QUALIFY absent")
	}
	direct, _ := filepath.Glob(filepath.Join(dir, "*.direct.json"))
	if len(direct) == 0 {
		t.Fatal("aucune référence")
	}
	for _, reference := range direct {
		name := strings.TrimSuffix(filepath.Base(reference), ".direct.json")
		for _, tool := range []string{"syft", "trivy"} {
			t.Run(name+"/"+tool, func(t *testing.T) {
				t.Parallel()
				compare(t, reference, filepath.Join(dir, name+"."+tool+".json"))
			})
		}
	}
}

func trivySBOM(t *testing.T, archive []byte) []byte {
	t.Helper()
	dir := t.TempDir()
	untar := exec.Command("tar", "-x", "-C", dir)
	untar.Stdin = bytes.NewReader(archive)
	if err := untar.Run(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(context.Background(), os.Getenv("TRIVY"), "sbom", "--scanners", "vuln", "--cache-dir", os.Getenv("TRIVY_DB_DIR"), "--cache-backend", "memory", "--skip-db-update", "--skip-java-db-update",
		"--offline-scan", "--skip-version-check", "--disable-telemetry", "--list-all-pkgs", "--format", "json", "--quiet", filepath.Join(dir, sandbox.SBOMFile)).Output()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func compare(t *testing.T, reference, sbom string) {
	raw, err := os.ReadFile(reference)
	if err != nil {
		t.Fatal(err)
	}
	var d trivyReport
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]bool{}
	for _, r := range d.Results {
		for _, x := range r.Vulnerabilities {
			ecosystem, n, v, purl, _ := identity(x.PkgIdentifier.PURL)
			v = strings.TrimPrefix(withEpoch(Package{Version: v, PURL: purl}, x.PkgIdentifier.PURL).Version, "v")
			if want[ecosystem] == nil {
				want[ecosystem] = map[string]bool{}
			}
			want[ecosystem][strings.Join([]string{x.VulnerabilityID, n, v, strings.ToLower(x.Severity), strings.ReplaceAll(x.FixedVersion, " ", "")}, "|")] = true
		}
	}
	document, err := os.ReadFile(sbom)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var archive bytes.Buffer
	p, err := Prepare(document, dir, false, &archive)
	if err != nil {
		t.Fatal(err)
	}
	e, err := Evaluate(p, sandbox.Result{Profile: sandbox.SBOMRescan, Database: &sandbox.Database{ID: "db", UpdatedAt: time.Now()}, Tools: []sandbox.Tool{{Name: "trivy", Version: "0.77.0", Status: sandbox.OK, Report: trivySBOM(t, archive.Bytes())}}}, dir, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	inventory, _ := os.ReadFile(filepath.Join(dir, inventoryFile))
	_, findings := lines(t, inventory)
	got := map[string]map[string]bool{}
	for _, f := range findings {
		c := f.Component
		if got[c.Ecosystem] == nil {
			got[c.Ecosystem] = map[string]bool{}
		}
		got[c.Ecosystem][strings.Join([]string{f.RuleID, c.Name, strings.TrimPrefix(c.Version, "v"), f.Severity, strings.ReplaceAll(strings.Join(f.FixedVersions, ","), " ", "")}, "|")] = true
	}
	var s strings.Builder
	_, _ = fmt.Fprintf(&s, "générateur=%v système=%v sujet=%v conversions=%v limites=%v\n", p.Document.Generator, p.Document.System, p.Document.Subject.Digest != nil, e.Conversions, e.Warnings)
	for _, c := range e.Ecosystems {
		both := 0
		var lost, extra []string
		for k := range want[c.Ecosystem] {
			if got[c.Ecosystem][k] {
				both++
			} else {
				lost = append(lost, k)
			}
		}
		for k := range got[c.Ecosystem] {
			if !want[c.Ecosystem][k] {
				extra = append(extra, k)
			}
		}
		delete(want, c.Ecosystem)
		slices.Sort(lost)
		slices.Sort(extra)
		_, _ = fmt.Fprintf(&s, "  %-10s paquets=%d non évalués=%d %v | référence=%d retrouvés=%d perdus=%d en trop=%d %v %v\n", c.Ecosystem, c.Packages, c.NotEvaluated, c.Reasons, both+len(lost), both, len(lost), len(extra), lost[:min(3, len(lost))], extra[:min(3, len(extra))])
	}
	for _, k := range slices.Sorted(maps.Keys(want)) {
		_, _ = fmt.Fprintf(&s, "  %-10s ABSENT de la SBOM | référence=%d\n", k, len(want[k]))
	}
	t.Log(s.String())
}
