package scan

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// ReportInvalid : le rapport existe mais ne respecte pas le format attendu de la version épinglée.
const ReportInvalid = "REPORT_INVALID"

var (
	errReport    = errors.New("rapport non conforme")
	toolErrors   = map[string]string{sandbox.Failed: "SCANNER_FAILED", sandbox.Timeout: "SCANNER_TIMEOUT", sandbox.OutputLimit: "LIMIT_EXCEEDED", sandbox.NoDatabase: "KNOWLEDGE_MISSING"}
	ruleFormat   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	aliasFormat  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	license      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$`)
	incompletely = []string{"path_skipped", "submodule_skipped", "lfs_content_skipped", "lockfiles_truncated"}
)

func tooMany() error {
	return &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "inventaire au-delà du nombre de lignes ou de la taille d'artefact autorisés"}
}

// inventory accumule les lignes ; une même bibliothèque vue à plusieurs endroits n'en fait qu'une.
type inventory struct {
	components []Component
	index      map[Package]int
	findings   []Finding
	redacted   bool
	read       map[string]bool // fichiers que l'outil en cours prouve avoir lus
}

func (v *inventory) clean(s string) string {
	s, changed := scrub(s)
	v.redacted = v.redacted || changed
	return s
}

// identify préfère la purl, commune aux deux outils, au nom propre à chacun.
func (v *inventory) identify(purl, ecosystem, name, version string) (Package, bool) {
	p := Package{Ecosystem: ecosystem, Name: name, Version: version}
	if e, n, ver, canonical, ok := identity(purl); ok {
		p = Package{e, n, ver, canonical}
		if ver == "" {
			p.Version = version
		}
	}
	p.Name, p.Version = v.clean(p.Name), v.clean(p.Version)
	if p.Version == "" {
		p.Version = "unknown"
	}
	return p, ecosystemFormat.MatchString(p.Ecosystem) && text(p.Name, 512) && text(p.Version, 256)
}

func (v *inventory) add(c Component) {
	key := Package{c.Ecosystem, c.Type + "\x00" + c.Name, c.Version, c.PURL}
	i, known := v.index[key]
	if !known {
		v.index[key] = len(v.components)
		c.Kind = "component"
		v.components = append(v.components, c)
		return
	}
	for _, l := range c.Locations {
		if have := &v.components[i]; len(have.Locations) < 16 && !slices.Contains(have.Locations, l) {
			have.Locations = append(have.Locations, l)
		}
	}
}

// Fetched est ce que la récupération a constaté.
type Fetched struct {
	Commit      string      `json:"commit"`
	CapturedAt  time.Time   `json:"captured_at"`
	Covered     []string    `json:"covered"`
	Unsupported []string    `json:"unsupported"`
	Locks       []string    `json:"locks"`
	Platforms   []Component `json:"platforms"`
	Warnings    []string    `json:"warnings"`
}

// Normalize écrit l'inventaire et le SBOM dans dir et rend le résultat, sans identifiants d'artefact.
func Normalize(f Fetched, in sandbox.Result, dir string, maxArtifact int64) (r Result, hasSBOM, python bool, err error) {
	r = Result{SchemaVersion: 2, Profile: in.Profile, Snapshot: Snapshot{Scope: "source", ImmutableRef: f.Commit, CapturedAt: f.CapturedAt.UTC().Truncate(time.Second)}}
	warnings := slices.Concat(f.Warnings, in.Warnings)
	// Un contenu non transmis limite ce que chaque outil a pu voir.
	hidden := slices.ContainsFunc(f.Warnings, func(w string) bool { return slices.Contains(incompletely, w) })
	v := &inventory{index: map[Package]int{}}
	for _, c := range f.Platforms {
		v.add(c)
	}
	var bom *sbom
	for _, name := range []string{"syft", "trivy", "gitleaks"} {
		s := Scanner{Name: name, Version: "unknown", Status: failed, ErrorCode: "SCANNER_MISSING", Coverage: Coverage{[]string{}, []string{}}}
		if name != "gitleaks" {
			s.Coverage = Coverage{f.Covered, f.Unsupported}
		}
		if i := slices.IndexFunc(in.Tools, func(t sandbox.Tool) bool { return t.Name == name }); i >= 0 {
			tool := in.Tools[i]
			s.Version, s.ErrorCode = tool.Version, toolErrors[tool.Status]
			if tool.Status == sandbox.OK {
				var err error
				v.read = map[string]bool{}
				switch name {
				case "syft":
					bom, err = syft(tool.Report, v)
				case "trivy":
					err = trivy(tool.Report, v)
				case "gitleaks":
					err = gitleaks(tool.Report, v)
				}
				var limit *policy.Error
				switch {
				case errors.As(err, &limit):
					return r, false, false, err
				case err != nil:
					s.ErrorCode = ReportInvalid
				default:
					s.Status = complete
					if hidden || (name != "gitleaks" && len(f.Unsupported) > 0) {
						s.Status = partial
					}
					if name != "gitleaks" && slices.ContainsFunc(f.Locks, func(lock string) bool { return !v.read[lock] }) {
						s.Status = partial
						warnings = append(warnings, "lockfile_not_analysed")
					}
				}
			} else if s.ErrorCode == "" {
				s.ErrorCode = "SCANNER_FAILED"
			}
		}
		if name == "trivy" && in.Database != nil {
			s.Knowledge = &Knowledge{in.Database.ID, in.Database.UpdatedAt.UTC().Truncate(time.Second), in.Database.Stale}
			if in.Database.Stale {
				warnings = append(warnings, "knowledge_stale")
				if s.Status == complete {
					s.Status = partial
				}
			}
		}
		if s.Status == failed {
			warnings = append(warnings, name+"_not_completed")
		}
		r.Scanners = append(r.Scanners, s)
	}
	// Le catalogue des fins de support arrive avec les bundles (phase 5) : l'absence est déclarée, pas tue.
	r.Scanners = append(r.Scanners, Scanner{Name: "eol", Version: "none", Status: "unsupported", ErrorCode: "KNOWLEDGE_MISSING", Coverage: Coverage{[]string{}, []string{}}})
	warnings = append(warnings, "eol_catalog_missing")
	if v.redacted {
		warnings = append(warnings, "sensitive_value_redacted")
	}
	slices.Sort(warnings)
	r.Warnings = append([]string{}, slices.Compact(warnings)...)
	r.Counts = Counts{len(v.components), len(v.findings)}
	if len(v.components) > maxLines || len(v.findings) > maxLines {
		return r, false, false, tooMany()
	}
	if err := v.write(filepath.Join(dir, inventoryFile), maxArtifact); err != nil {
		return r, false, false, err
	}
	if bom == nil {
		return r, false, false, nil
	}
	python = slices.ContainsFunc(v.components, func(c Component) bool { return c.Ecosystem == "pypi" && strings.Contains(c.Name, "-") })
	return r, true, python, bom.write(filepath.Join(dir, sbomFile), r.Snapshot, r.Scanners[0].Version, maxArtifact)
}

// capped refuse un fichier trop grand au lieu de le tronquer.
type capped struct {
	w    io.Writer
	left int64
}

func (c *capped) Write(p []byte) (int, error) {
	if c.left -= int64(len(p)); c.left < 0 {
		return 0, tooMany()
	}
	return c.w.Write(p)
}

func create(path string, limit int64, fill func(*json.Encoder) error) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(&capped{f, limit}, 64<<10)
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	err = errors.Join(fill(e), w.Flush(), f.Close())
	return err
}

func (v *inventory) write(path string, limit int64) error {
	return create(path, limit, func(e *json.Encoder) error {
		if err := e.Encode(header{"inventory", 1, len(v.components), len(v.findings)}); err != nil {
			return err
		}
		for _, c := range v.components {
			if err := e.Encode(c); err != nil {
				return err
			}
		}
		for _, f := range v.findings {
			f.Kind = "finding"
			if err := e.Encode(f); err != nil {
				return err
			}
		}
		return nil
	})
}

type trivyVulnerability struct {
	VulnerabilityID  string
	VendorIDs        []string
	PkgName          string
	PkgIdentifier    struct{ PURL, BOMRef string }
	InstalledVersion string
	FixedVersion     string
	Severity         string
	Title            string
}

type trivyReport struct {
	SchemaVersion int
	ArtifactType  string
	Results       []struct {
		Target, Type    string
		Packages        []struct{ Identifier struct{ BOMRef string } }
		Vulnerabilities []trivyVulnerability
	}
}

func parseTrivy(raw []byte, kind string) (d trivyReport, err error) {
	if json.Unmarshal(raw, &d) != nil || d.SchemaVersion != 2 || d.ArtifactType != kind {
		return d, errReport
	}
	return d, nil
}

// finding contrôle et réduit une vulnérabilité ; le composant et l'emplacement restent à fixer.
func (x trivyVulnerability) finding(v *inventory) (Finding, error) {
	severity := strings.ToLower(x.Severity)
	if !slices.Contains([]string{"critical", "high", "medium", "low"}, severity) {
		severity = "unknown"
	}
	fixed := strings.FieldsFunc(v.clean(x.FixedVersion), func(c rune) bool { return c == ',' })
	for i := range fixed {
		fixed[i] = strings.TrimSpace(fixed[i])
	}
	fixed = slices.DeleteFunc(fixed, func(s string) bool { return s == "" })
	if x.PkgName == "" || x.InstalledVersion == "" || !ruleFormat.MatchString(x.VulnerabilityID) || len(fixed) > 64 || len(x.VendorIDs) > 64 ||
		slices.ContainsFunc(x.VendorIDs, func(a string) bool { return !aliasFormat.MatchString(a) }) || slices.ContainsFunc(fixed, func(s string) bool { return !text(s, 256) }) {
		return Finding{}, errReport
	}
	return Finding{Class: "cve", RuleID: x.VulnerabilityID, Aliases: x.VendorIDs, Severity: severity, FixedVersions: fixed, Title: title(v.clean(x.Title))}, nil
}

func trivy(raw []byte, v *inventory) error {
	d, err := parseTrivy(raw, "filesystem")
	if err != nil {
		return err
	}
	var found []Finding
	for _, r := range d.Results {
		v.read[location(r.Target)] = true
		target := v.clean(location(r.Target))
		for _, x := range r.Vulnerabilities {
			one, err := x.finding(v)
			p, ok := v.identify(x.PkgIdentifier.PURL, r.Type, x.PkgName, x.InstalledVersion)
			if err != nil || !ok || !text(target, 1024) {
				return errReport
			}
			one.Component, one.Location = &p, target
			found = append(found, one)
			if len(found) > maxLines {
				return tooMany()
			}
		}
	}
	v.findings = append(v.findings, found...)
	return nil
}

// title est un texte d'affichage : le raccourcir est sans conséquence.
func title(s string) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " ")
	for len(s) > 250 {
		s = strings.TrimSpace(strings.ToValidUTF8(s[:247], "")) + "…"
	}
	if !text(s, 256) {
		return ""
	}
	return s
}

func gitleaks(raw []byte, v *inventory) error {
	var d []struct {
		RuleID, File, Secret, Match string
		StartLine                   int
	}
	if json.Unmarshal(raw, &d) != nil || d == nil {
		return errReport
	}
	var found []Finding
	for _, f := range d {
		// Une valeur non masquée rend tout le rapport intransmissible.
		if f.Secret != "REDACTED" || !strings.Contains(f.Match, "REDACTED") || !strings.HasPrefix(f.File, "/input/") || !ruleFormat.MatchString(f.RuleID) || f.StartLine < 0 {
			return errReport
		}
		// Gravité inconnue : Gitleaks n'en fournit pas et la validité du secret n'est jamais testée.
		one := Finding{Class: "secret", RuleID: f.RuleID, Location: v.clean(location(f.File)), Line: f.StartLine, Severity: "unknown"}
		if !text(one.Location, 1024) {
			return errReport
		}
		found = append(found, one)
		if len(found) > maxLines {
			return tooMany()
		}
	}
	v.findings = append(v.findings, found...)
	return nil
}

// sbom est reconstruit à partir de champs connus : le document de Syft recopie des adresses et des métadonnées du dépôt.
type sbom struct {
	components   []any
	dependencies []any
}

type object = map[string]any

func syft(raw []byte, v *inventory) (*sbom, error) {
	var d struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Ref        string `json:"bom-ref"`
			Type       string `json:"type"`
			Name       string `json:"name"`
			Version    string `json:"version"`
			PURL       string `json:"purl"`
			Licenses   []struct{ License struct{ ID string } }
			Properties []struct{ Name, Value string }
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(raw, &d) != nil || d.BOMFormat != "CycloneDX" || d.SpecVersion != "1.6" {
		return nil, errReport
	}
	out, refs := &sbom{components: []any{}, dependencies: []any{}}, map[string]string{}
	for _, c := range d.Components {
		if c.Type == "file" {
			continue
		}
		p, ok := v.identify(c.PURL, "generic", c.Name, c.Version)
		if !ok {
			return nil, errReport
		}
		line := Component{Type: "library", Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, PURL: p.PURL, Locations: []string{}}
		for _, property := range c.Properties {
			if !strings.HasPrefix(property.Name, "syft:location:") || !strings.HasSuffix(property.Name, ":path") {
				continue
			}
			v.read[location(property.Value)] = true
			if len(line.Locations) < 16 {
				if l := v.clean(location(property.Value)); text(l, 1024) && !slices.Contains(line.Locations, l) {
					line.Locations = append(line.Locations, l)
				}
			}
		}
		v.add(line)
		if len(v.components) > maxLines {
			return nil, tooMany()
		}
		ref := "c" + strconv.Itoa(len(out.components)+1)
		refs[c.Ref] = ref
		entry := object{"bom-ref": ref, "type": "library", "name": p.Name, "version": p.Version}
		if p.PURL != "" {
			entry["purl"] = p.PURL
		}
		var licenses, locations []any
		for _, l := range c.Licenses {
			if license.MatchString(l.License.ID) && len(licenses) < 32 {
				licenses = append(licenses, object{"license": object{"id": l.License.ID}})
			}
		}
		for i, l := range line.Locations {
			locations = append(locations, object{"name": "syft:location:" + strconv.Itoa(i) + ":path", "value": l})
		}
		if licenses != nil {
			entry["licenses"] = licenses
		}
		if locations != nil {
			entry["properties"] = locations
		}
		out.components = append(out.components, entry)
	}
	for _, x := range d.Dependencies {
		if refs[x.Ref] == "" {
			continue
		}
		on := []string{}
		for _, ref := range x.DependsOn {
			if refs[ref] != "" {
				on = append(on, refs[ref])
			}
		}
		out.dependencies = append(out.dependencies, object{"ref": refs[x.Ref], "dependsOn": on})
	}
	return out, nil
}

func (b *sbom) write(path string, s Snapshot, version string, limit int64) error {
	return create(path, limit, func(e *json.Encoder) error {
		return e.Encode(object{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
			"metadata": object{"timestamp": s.CapturedAt.Format(time.RFC3339), "component": object{"type": "application", "bom-ref": "source", "name": "source", "version": s.ImmutableRef},
				"tools": object{"components": []any{object{"type": "application", "name": "syft", "version": version}}}},
			"components": b.components, "dependencies": b.dependencies})
	})
}
