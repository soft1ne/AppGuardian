package scan

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/isolate"
	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
	"github.com/soft1ne/appguardian/agent/internal/source"
)

// Roles liste les traitements exécutés hors du processus de l'agent.
func Roles() map[string]isolate.Role {
	return map[string]isolate.Role{"fetch": fetchRole, "normalize": normalizeRole, "verify": verifyRole}
}

type fetchRequest struct {
	Connection config.Connection `json:"connection"`
	ProjectKey string            `json:"project_key"`
	Commit     string            `json:"commit"`
	Ref        string            `json:"ref"`
	Dir        string            `json:"dir"`
	MaxBytes   int64             `json:"max_bytes"`
}

// fetchRole lit un commit et l'écrit en tar. Seul ce processus détient le jeton Git et joint l'hôte.
func fetchRole(ctx context.Context, raw json.RawMessage, _ io.Reader, out io.Writer) (any, error) {
	var q fetchRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	git, err := source.NewGitLab(q.Connection)
	if err != nil {
		return nil, err
	}
	defer git.Close()
	project, err := git.Project(ctx, q.ProjectKey)
	if err != nil {
		return nil, err
	}
	commit := q.Commit
	if commit == "" {
		if commit, err = git.Commit(ctx, project, q.Ref); err != nil {
			return nil, err
		}
	}
	f := Fetched{Commit: commit, CapturedAt: time.Now()}
	snapshot, err := git.Fetch(ctx, project, commit, q.Dir, q.MaxBytes)
	if err != nil {
		return nil, err
	}
	defer snapshot.Close()
	var p platforms
	content, err := snapshot.WriteTar(ctx, out, &p)
	if err != nil {
		return nil, err
	}
	f.Covered, f.Unsupported = ecosystems(content.Paths)
	f.Warnings, f.Platforms = append([]string{}, content.Warnings...), p.list
	var truncated bool
	if f.Locks, truncated = lockfiles(content.Paths); truncated {
		f.Warnings = append(f.Warnings, "lockfiles_truncated")
	}
	if p.redacted {
		f.Warnings = append(f.Warnings, "sensitive_value_redacted")
	}
	if p.overflow {
		f.Warnings = append(f.Warnings, "platforms_truncated")
	}
	return f, nil
}

type normalizeRequest struct {
	Fetched     Fetched `json:"fetched"`
	Profile     string  `json:"profile"`
	BundleID    string  `json:"bundle_id"`
	Dir         string  `json:"dir"`
	MaxArtifact int64   `json:"max_artifact"`
}

type normalized struct {
	Result Result `json:"result"`
	SBOM   bool   `json:"sbom"`
}

// normalizeRole lit les rapports du lanceur : ils dérivent d'un dépôt hostile et n'entrent jamais dans l'agent.
func normalizeRole(_ context.Context, raw json.RawMessage, in io.Reader, _ io.Writer) (any, error) {
	var q normalizeRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	native, err := sandbox.ReadResult(in, q.Profile)
	if err != nil {
		return nil, &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "réponse incomplète du lanceur de scanners", Retryable: true}
	}
	if db := native.Database; db != nil && q.BundleID != InstalledBundle && q.BundleID != db.ID {
		// Une autre base que celle demandée ne répond pas à la question posée.
		for i := range native.Tools {
			if native.Tools[i].Name == "trivy" {
				native.Tools[i].Status, native.Tools[i].Report = sandbox.NoDatabase, nil
			}
		}
		native.Database = nil
	}
	r, sbom, err := Normalize(q.Fetched, native, q.Dir, q.MaxArtifact)
	return normalized{r, sbom}, err
}

// readOnly : droits GitLab sans effet. Tout autre droit est considéré comme une écriture possible.
var readOnly = []string{"read_api", "read_repository", "read_user", "read_registry", "read_virtual_registry", "read_observability", "profile", "email", "openid", "self_rotate"}

type verification struct {
	SchemaVersion   int               `json:"schema_version"`
	Provider        string            `json:"provider"`
	Host            string            `json:"host"`
	ProviderVersion *string           `json:"provider_version"`
	Token           tokenState        `json:"token"`
	Projects        []verifiedProject `json:"projects"`
	Patterns        []string          `json:"patterns"`
	Warnings        []string          `json:"warnings"`
}

type tokenState struct {
	Scopes      []string `json:"scopes"`
	ExpiresAt   *string  `json:"expires_at"`
	WriteAccess string   `json:"write_access"`
}

type verifiedProject struct {
	ProjectKey    string  `json:"project_key"`
	Path          string  `json:"path"`
	DefaultBranch *string `json:"default_branch"`
}

type verifyRequest struct {
	Connection config.Connection `json:"connection"`
}

// verifyRole ne parcourt pas l'instance : il ne décrit que les dépôts nommés dans la configuration locale. La découverte est en phase 4.
func verifyRole(ctx context.Context, raw json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
	var q verifyRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	git, err := source.NewGitLab(q.Connection)
	if err != nil {
		return nil, err
	}
	defer git.Close()
	v := verification{SchemaVersion: 1, Provider: "gitlab", Host: q.Connection.Host, Projects: []verifiedProject{}, Patterns: []string{}, Warnings: []string{}}
	token, err := git.Token(ctx)
	if err != nil {
		return nil, err
	}
	v.Token = tokenState{token.Scopes, token.ExpiresAt, "none"}
	switch {
	case token.Scopes == nil:
		v.Token.WriteAccess = "unknown"
		v.Warnings = append(v.Warnings, "token_rights_unknown")
	case slices.ContainsFunc(token.Scopes, func(s string) bool { return !slices.Contains(readOnly, s) }):
		v.Token.WriteAccess = "present"
		v.Warnings = append(v.Warnings, "token_can_write")
	}
	version, err := git.Version(ctx)
	if err != nil {
		return nil, err
	}
	if version, _ = scrub(version); text(version, 64) {
		v.ProviderVersion = &version
	}
	for _, allowed := range q.Connection.Projects {
		if strings.HasSuffix(allowed, "/**") {
			v.Patterns = append(v.Patterns, allowed)
			continue
		}
		if len(v.Projects) == 200 {
			v.Warnings = append(v.Warnings, "projects_truncated")
			break
		}
		p, err := git.Project(ctx, allowed)
		if err != nil {
			if e, ok := err.(*policy.Error); ok && !e.Retryable && e.Code != "AUTH_INVALID" {
				v.Warnings = append(v.Warnings, "project_unavailable")
				continue
			}
			return nil, err
		}
		one := verifiedProject{ProjectKey: source.ProjectKey(p), Path: p.Path}
		if text(p.DefaultBranch, 200) {
			one.DefaultBranch = &p.DefaultBranch
		}
		v.Projects = append(v.Projects, one)
	}
	slices.Sort(v.Warnings)
	v.Warnings = slices.Compact(v.Warnings)
	return v, nil
}
