package remediate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/deps"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/isolate"
	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/relay"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
	"github.com/soft1ne/appguardian/agent/internal/scan"
)

// Parameters réunit ce que les quatre missions ont en commun.
type Parameters struct {
	Target
	ConnectionID string  `json:"connection_id"`
	Locator      Locator `json:"locator"`
	AllowRecent  bool    `json:"allow_recent"`
	ArtifactID   string  `json:"change_set_artifact_id"`
	SHA256       string  `json:"change_set_sha256"`
	Size         int64   `json:"change_set_size_bytes"`
	Digest       string  `json:"content_digest"`
	BundleID     string  `json:"knowledge_bundle_id"`
}

func capabilities(c config.Config, own ...string) []string {
	return append(own, scan.ConnectionCapabilities(c)...)
}

func limits(c config.Config, job contracts.Job) isolate.Limits {
	return isolate.Limits{Memory: c.Sandbox.HelperMemoryBytes, FileBytes: job.Limits.MaxInputBytes, CPUSeconds: max(job.Limits.CPUSeconds, 1)}
}

// Prepare lit une mission, contrôle la connexion et ouvre un espace de travail. release le détruit.
func Prepare(c config.Config, job contracts.Job) (p Parameters, conn config.Connection, dir string, release func(), err error) {
	release = func() {}
	if err = json.Unmarshal(job.Parameters, &p); err != nil {
		return
	}
	for i, v := range p.Target.From { // Composer écrit « v3.3.7 » là où les verrous lus ici donnent « 3.3.7 »
		p.Target.From[i] = strings.TrimPrefix(v, "v")
	}
	var ok bool
	if conn, ok = c.Connection(p.ConnectionID); !ok {
		err = &policy.Error{Code: "TARGET_FORBIDDEN", Detail: "connexion hors de la liste locale autorisée"}
		return
	}
	if dir, err = os.MkdirTemp(c.WorkDir, "mission-"); err != nil {
		err = &policy.Error{Code: "TRANSIENT_STORAGE", Detail: badWorkspace, Retryable: true}
		return
	}
	return p, conn, dir, func() { _ = os.RemoveAll(dir) }, nil
}

func conform(schema string, v any) (json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if contracts.Validate(schema, raw) != nil {
		return nil, &policy.Error{Code: "INVALID_INPUT", Detail: "résultat hors contrat"}
	}
	return raw, nil
}

// Resolve prépare une correction. Le contenu du dépôt n'atteint que des processus isolés et la sandbox du résolveur.
type Resolve struct {
	Config config.Config
	Store  scan.Storage
}

func (Resolve) Type() string { return "remediation.resolve" }
func (h Resolve) Capabilities() []string {
	return capabilities(h.Config, "deps.npm.v1", "deps.composer.v1")
}
func (Resolve) Validate(job contracts.Job) error { return validTarget(job) }

func validTarget(job contracts.Job) error {
	var p Parameters
	if json.Unmarshal(job.Parameters, &p) != nil || !p.valid() {
		return &policy.Error{Code: "TARGET_FORBIDDEN", Detail: "nom de paquet ou version refusé"}
	}
	return nil
}

type proposal struct {
	ChangeSetID string       `json:"change_set_artifact_id"`
	PatchID     string       `json:"patch_artifact_id"`
	Digest      string       `json:"content_digest"`
	Files       []deps.File  `json:"files"`
	Changes     deps.Changes `json:"changes"`
}

type resolution struct {
	SchemaVersion int       `json:"schema_version"`
	Outcome       string    `json:"outcome"`
	Reason        *string   `json:"reason"`
	Subject       *string   `json:"subject"`
	Direct        *bool     `json:"direct"`
	BaseCommit    string    `json:"base_commit"`
	Proposal      *proposal `json:"proposal"`
	Warnings      []string  `json:"warnings"`
}

func (h Resolve) Execute(ctx context.Context, job contracts.Job) (any, error) {
	p, conn, dir, release, err := Prepare(h.Config, job)
	defer release()
	if err != nil {
		return nil, err
	}
	request := base{conn, p.Locator, p.Target, h.Config.Registries, dir, job.Limits.MaxInputBytes}
	var found located
	if err := isolate.Run(ctx, "locate", limits(h.Config, job), request, nil, nil, &found); err != nil {
		return nil, err
	}
	out := resolution{SchemaVersion: 1, Outcome: "blocked", BaseCommit: p.Locator.Commit, Warnings: found.Warnings}
	refuse := func(b blockage) (any, error) {
		out.Reason = &b.Reason
		if b.Subject != "" {
			out.Subject = &b.Subject
		}
		return conform("results/remediation.resolve.v1.json", out)
	}
	if found.Blocked != nil {
		return refuse(*found.Blocked)
	}
	resolver := sandbox.NewClient(h.Config.Resolver.Socket)
	for i, f := range found.Folders {
		q := sandbox.Resolution{Ecosystem: p.Ecosystem, Package: p.Package, Version: p.To, Direct: f.Direct, AllowRecent: p.AllowRecent, PHP: f.PHP}
		if q.Manifest, err = os.ReadFile(file(dir, i, "after", "manifest")); err == nil {
			q.Lock, err = os.ReadFile(file(dir, i, "before", "lock"))
		}
		if err != nil {
			return nil, err
		}
		answer, err := resolver.Resolve(ctx, q)
		switch {
		case context.Cause(ctx) != nil:
			return nil, context.Cause(ctx)
		case errors.Is(err, sandbox.ErrInput):
			return refuse(blockage{deps.BadLock, f.Prefix})
		case err != nil:
			return nil, &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "résolveur de dépendances indisponible", Retryable: true}
		case answer.State == relay.Down:
			return nil, &policy.Error{Code: "NETWORK_TIMEOUT", Detail: "registre de paquets injoignable depuis le relais", Retryable: true}
		case answer.State == sandbox.Unresolvable && !f.Direct:
			return refuse(blockage{deps.BlockedByOwner, deps.Parents(p.Ecosystem, q.Lock, p.Package)})
		case answer.State != sandbox.Solved:
			return refuse(blockage{answer.State, p.Package + "@" + p.To})
		}
		if err := os.WriteFile(file(dir, i, "after", "lock"), answer.Lock, 0o600); err != nil {
			return nil, err
		}
	}
	var made assembled
	if err := isolate.Run(ctx, "assemble", limits(h.Config, job), assembleRequest{request, found.Folders}, nil, nil, &made); err != nil {
		return nil, err
	}
	if made.Blocked != nil {
		return refuse(*made.Blocked)
	}
	one := proposal{Digest: made.Digest, Files: made.Files, Changes: made.Changes}
	if one.ChangeSetID, err = h.Store.Upload(ctx, job.Ref, changeSet, filepath.Join(dir, changeSet)); err != nil {
		return nil, err
	}
	if one.PatchID, err = h.Store.Upload(ctx, job.Ref, patchFile, filepath.Join(dir, patchFile)); err != nil {
		return nil, err
	}
	out.Outcome, out.Direct, out.Proposal = "proposed", &made.Direct, &one
	raw, err := conform("results/remediation.resolve.v1.json", out)
	return executor.Outcome{Result: raw, ArtifactIDs: []string{one.ChangeSetID, one.PatchID}}, err
}

// Verify refait le contrôle depuis le dépôt et compare deux analyses, avant et après, avec la même base.
type Verify struct {
	Config config.Config
	Store  scan.Storage
}

func (Verify) Type() string { return "remediation.verify" }
func (h Verify) Capabilities() []string {
	return capabilities(h.Config, "deps.verify.v1", "trivy.fs.v1")
}
func (Verify) Validate(job contracts.Job) error { return validTarget(job) }

type repository struct {
	Protected *bool    `json:"target_protected"`
	Effects   []string `json:"branch_effects"`
}

type verification struct {
	SchemaVersion   int              `json:"schema_version"`
	BaseCommit      string           `json:"base_commit"`
	Current         bool             `json:"base_is_current"`
	Digest          string           `json:"content_digest"`
	Violations      []string         `json:"violations"`
	Reached         bool             `json:"target_reached"`
	Changes         deps.Changes     `json:"changes"`
	Analysis        analysis         `json:"analysis"`
	Vulnerabilities *vulnerabilities `json:"vulnerabilities"`
	Repository      repository       `json:"repository"`
	Warnings        []string         `json:"warnings"`
}

// Download récupère la correction annoncée, à son empreinte exacte.
func Download(ctx context.Context, store scan.Storage, job contracts.Job, p Parameters, dir string) error {
	if p.Size > job.Limits.MaxInputBytes {
		return &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "correction plus grande que la limite locale"}
	}
	if err := store.Download(ctx, job.Ref, p.ArtifactID, filepath.Join(dir, changeSet), p.SHA256, p.Size); err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		return &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "correction indisponible ou différente de celle annoncée", Retryable: true}
	}
	return nil
}

func (h Verify) Execute(ctx context.Context, job contracts.Job) (any, error) {
	p, conn, dir, release, err := Prepare(h.Config, job)
	defer release()
	if err != nil {
		return nil, err
	}
	if err := Download(ctx, h.Store, job, p, dir); err != nil {
		return nil, err
	}
	var c rechecked
	request := recheckRequest{base{conn, p.Locator, p.Target, h.Config.Registries, dir, job.Limits.MaxInputBytes}, p.Digest}
	if err := isolate.Run(ctx, "recheck", limits(h.Config, job), request, nil, nil, &c); err != nil {
		return nil, err
	}
	out := verification{SchemaVersion: 1, BaseCommit: p.Locator.Commit, Current: c.Current, Digest: p.Digest, Violations: c.Violations, Reached: c.Reached, Changes: c.Changes,
		Analysis: analysis{State: "error"}, Repository: repository{c.Protected, c.Effects}, Warnings: []string{}}
	// Un contenu hors périmètre n'est pas analysé : son refus est déjà acquis.
	if len(c.Violations) == 0 {
		for _, name := range []string{"before", "after"} {
			if err := h.scan(ctx, filepath.Join(dir, name)); err != nil {
				return nil, err
			}
		}
		var r compared
		if err := isolate.Run(ctx, "compare", limits(h.Config, job), compareRequest{dir, p.BundleID, c.Locks}, nil, nil, &r); err != nil {
			return nil, err
		}
		out.Analysis, out.Vulnerabilities = r.Analysis, r.Vulnerabilities
	}
	return conform("results/remediation.verify.v1.json", out)
}

func (h Verify) scan(ctx context.Context, name string) error {
	in, err := os.Open(name + ".tar")
	if err != nil {
		return err
	}
	defer in.Close()
	reports, err := sandbox.NewClient(h.Config.Sandbox.Socket).Scan(ctx, sandbox.SourceStandard, in)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		return &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "lanceur de scanners indisponible", Retryable: !errors.Is(err, sandbox.ErrInput)}
	}
	defer reports.Close()
	out, err := os.OpenFile(name+".reports", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(reports, 4*sandbox.MaxReport))
	if err = errors.Join(err, out.Close()); err != nil {
		return &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "réponse incomplète du lanceur de scanners", Retryable: true}
	}
	return nil
}

// Observe lit l'état d'une branche et de sa demande. C'est lui, et non le publicateur, qui permet de dire « publié ».
type Observe struct{ Config config.Config }

func (Observe) Type() string                 { return "change.observe" }
func (h Observe) Capabilities() []string     { return capabilities(h.Config, "git.observe.v1") }
func (Observe) Validate(contracts.Job) error { return nil }

func (h Observe) Execute(ctx context.Context, job contracts.Job) (any, error) {
	p, conn, _, release, err := Prepare(h.Config, job)
	defer release()
	if err != nil {
		return nil, err
	}
	var out observation
	if err := isolate.Run(ctx, "observe", limits(h.Config, job), observeRequest{conn, p.Locator.ProjectKey, Branch(p.Target)}, nil, nil, &out); err != nil {
		return nil, err
	}
	return conform("results/change.observe.v1.json", out)
}

// Handlers rend les missions que la configuration permet : sans résolveur, l'agent n'annonce pas savoir préparer.
func Handlers(c config.Config, store scan.Storage) []executor.Handler {
	if !slices.ContainsFunc(c.Security.AllowedConnections, func(name string) bool { return c.Connections[name].Kind == config.Git }) {
		return nil
	}
	out := []executor.Handler{Observe{c}}
	if c.Sandbox.Socket != "" {
		out = append(out, Verify{c, store})
	}
	if c.Resolver.Socket != "" {
		out = append(out, Resolve{c, store})
	}
	return out
}
