// Package scan transforme les rapports natifs en résultat normalisé. Tout doute devient une couverture partielle ou une erreur.
package scan

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

type Coverage struct {
	Ecosystems  []string `json:"ecosystems"`
	Unsupported []string `json:"unsupported"`
}

type Scanner struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Status      string   `json:"status"`
	BundleID    string   `json:"bundle_id,omitempty"`
	Coverage    Coverage `json:"coverage"`
	ErrorCode   string   `json:"error_code,omitempty"`
	ArtifactIDs []string `json:"artifact_ids"`
}

type Component struct {
	PURL    string `json:"purl,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Evidence struct {
	Source string `json:"source"`
	Scope  string `json:"scope"`
}

type Finding struct {
	Class         string     `json:"class"`
	RuleID        string     `json:"rule_id"`
	Aliases       []string   `json:"aliases,omitempty"`
	Component     *Component `json:"component,omitempty"`
	Location      string     `json:"location,omitempty"`
	Severity      string     `json:"severity"`
	FixedVersions []string   `json:"fixed_versions,omitempty"`
	Confidence    string     `json:"confidence"`
	Evidence      Evidence   `json:"evidence"`
}

type Snapshot struct {
	Scope        string    `json:"scope"`
	ImmutableRef string    `json:"immutable_ref"`
	CapturedAt   time.Time `json:"captured_at"`
}

type Result struct {
	SchemaVersion int       `json:"schema_version"`
	Snapshot      Snapshot  `json:"snapshot"`
	Scanners      []Scanner `json:"scanners"`
	Findings      []Finding `json:"findings"`
	OverallStatus string    `json:"overall_status"`
	Warnings      []string  `json:"warnings"`
}

const (
	complete = "complete"
	partial  = "partial"
	failed   = "error"
)

// ReportInvalid : le rapport existe mais ne respecte pas le format attendu de la version épinglée.
const ReportInvalid = "REPORT_INVALID"

var (
	errReport    = errors.New("rapport non conforme")
	toolErrors   = map[string]string{sandbox.Failed: "SCANNER_FAILED", sandbox.Timeout: "SCANNER_TIMEOUT", sandbox.OutputLimit: "LIMIT_EXCEEDED", sandbox.NoDatabase: "KNOWLEDGE_MISSING"}
	ruleFormat   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	incompletely = []string{"path_skipped", "submodule_skipped", "lfs_content_skipped"}
)

// Normalize produit le résultat d'un profil source. Le SBOM validé est rendu à part.
func Normalize(commit string, captured time.Time, paths, warnings []string, in sandbox.Result) (Result, []byte) {
	r := Result{SchemaVersion: 1, Snapshot: Snapshot{"source", commit, captured.UTC().Truncate(time.Second)}, Findings: []Finding{}, OverallStatus: complete,
		Warnings: slices.Concat([]string{}, warnings, in.Warnings)}
	covered, unsupported := ecosystems(paths)
	// Un contenu non transmis limite ce que chaque outil a pu voir.
	hidden := slices.ContainsFunc(warnings, func(w string) bool { return slices.Contains(incompletely, w) })
	var sbom []byte
	for _, name := range []string{"syft", "trivy", "gitleaks"} {
		s := Scanner{Name: name, Version: "unknown", Status: failed, ErrorCode: "SCANNER_MISSING", Coverage: Coverage{[]string{}, []string{}}, ArtifactIDs: []string{}}
		if name != "gitleaks" {
			s.Coverage = Coverage{covered, unsupported}
		}
		if i := slices.IndexFunc(in.Tools, func(t sandbox.Tool) bool { return t.Name == name }); i >= 0 {
			tool := in.Tools[i]
			s.Version, s.ErrorCode = tool.Version, toolErrors[tool.Status]
			if tool.Status == sandbox.OK {
				var findings []Finding
				var err error
				switch name {
				case "syft":
					if err = checkSBOM(tool.Report); err == nil {
						sbom = tool.Report
					}
				case "trivy":
					findings, err = trivy(tool.Report)
				case "gitleaks":
					findings, err = gitleaks(tool.Report)
				}
				if err != nil {
					s.ErrorCode = ReportInvalid
				} else {
					r.Findings = append(r.Findings, findings...)
					s.Status = complete
					if hidden || (name != "gitleaks" && len(unsupported) > 0) {
						s.Status = partial
					}
				}
			} else if s.ErrorCode == "" {
				s.ErrorCode = "SCANNER_FAILED"
			}
		}
		if name == "trivy" && in.Database != nil {
			s.BundleID = in.Database.ID
			if in.Database.Stale && s.Status == complete {
				s.Status = partial
			}
			if in.Database.Stale {
				r.Warnings = append(r.Warnings, "knowledge_stale")
			}
		}
		if s.Status == failed {
			r.Warnings = append(r.Warnings, name+"_not_completed")
		}
		r.Scanners = append(r.Scanners, s)
	}
	// Le catalogue des fins de support arrive avec les bundles (phase 5) : l'absence est déclarée, pas tue.
	r.Scanners = append(r.Scanners, Scanner{Name: "eol", Version: "none", Status: "unsupported", ErrorCode: "KNOWLEDGE_MISSING", Coverage: Coverage{[]string{}, []string{}}, ArtifactIDs: []string{}})
	r.Warnings = append(r.Warnings, "eol_catalog_missing")
	done := 0
	for _, s := range r.Scanners {
		if s.Status != complete {
			r.OverallStatus = partial
		}
		if s.Status == complete || s.Status == partial {
			done++
		}
	}
	if done == 0 {
		r.OverallStatus = failed
	}
	return r, sbom
}

func checkSBOM(raw []byte) error {
	var d struct {
		BOMFormat   string            `json:"bomFormat"`
		SpecVersion string            `json:"specVersion"`
		Components  []json.RawMessage `json:"components"`
	}
	if json.Unmarshal(raw, &d) != nil || d.BOMFormat != "CycloneDX" || d.SpecVersion != "1.6" || len(d.Components) > 100_000 {
		return errReport
	}
	return nil
}

func trivy(raw []byte) ([]Finding, error) {
	var d struct {
		SchemaVersion int
		ArtifactType  string
		Results       []struct {
			Target          string
			Vulnerabilities []struct {
				VulnerabilityID  string
				VendorIDs        []string
				PkgName          string
				PkgIdentifier    struct{ PURL string }
				InstalledVersion string
				FixedVersion     string
				Severity         string
			}
		}
	}
	if json.Unmarshal(raw, &d) != nil || d.SchemaVersion != 2 || d.ArtifactType != "filesystem" {
		return nil, errReport
	}
	var out []Finding
	for _, r := range d.Results {
		for _, v := range r.Vulnerabilities {
			severity := strings.ToLower(v.Severity)
			if !slices.Contains([]string{"critical", "high", "medium", "low"}, severity) {
				severity = "unknown"
			}
			fixed := strings.FieldsFunc(v.FixedVersion, func(c rune) bool { return c == ',' })
			for i := range fixed {
				fixed[i] = strings.TrimSpace(fixed[i])
			}
			// Un champ hors contrat invalide le rapport : tronquer une identité fausserait le rapprochement.
			if !ruleFormat.MatchString(v.VulnerabilityID) || v.PkgName == "" || v.InstalledVersion == "" || len(v.PkgName) > 512 || len(v.InstalledVersion) > 256 ||
				len(v.PkgIdentifier.PURL) > 1024 || len(r.Target) > 1024 || len(fixed) > 64 || len(v.VendorIDs) > 64 || len(out) >= 100_000 {
				return nil, errReport
			}
			out = append(out, Finding{Class: "cve", RuleID: v.VulnerabilityID, Aliases: v.VendorIDs, Component: &Component{v.PkgIdentifier.PURL, v.PkgName, v.InstalledVersion},
				Location: r.Target, Severity: severity, FixedVersions: fixed, Confidence: "scanner_reported", Evidence: Evidence{"trivy", "source"}})
		}
	}
	return out, nil
}

func gitleaks(raw []byte) ([]Finding, error) {
	var d []struct {
		RuleID, File, Secret, Match string
		StartLine                   int
	}
	if json.Unmarshal(raw, &d) != nil || d == nil {
		return nil, errReport
	}
	out := []Finding{}
	for _, f := range d {
		file, inside := strings.CutPrefix(f.File, "/input/")
		// Une valeur non masquée rend tout le rapport intransmissible.
		if f.Secret != "REDACTED" || !strings.Contains(f.Match, "REDACTED") || !inside || !ruleFormat.MatchString(f.RuleID) || f.StartLine < 0 || len(file) > 1000 || len(out) >= 100_000 {
			return nil, errReport
		}
		// Gravité inconnue : Gitleaks n'en fournit pas et la validité du secret n'est jamais testée.
		out = append(out, Finding{Class: "secret", RuleID: f.RuleID, Location: file + ":" + strconv.Itoa(f.StartLine), Severity: "unknown", Confidence: "scanner_reported", Evidence: Evidence{"gitleaks", "source"}})
	}
	return out, nil
}
