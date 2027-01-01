package scan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
	"github.com/soft1ne/appguardian/agent/internal/source"
)

// InstalledBundle demande la base présente dans la zone, quelle qu'elle soit ; son identifiant réel figure dans le résultat.
const InstalledBundle = "installed"

// maxResult reste sous la limite du serveur (1 Mio), enveloppe comprise.
const maxResult = 900 << 10

// Uploader publie un artefact sous le bail de la tentative.
type Uploader interface {
	Upload(ctx context.Context, ref contracts.Ref, key string, content []byte) (id string, err error)
}

// Repository exécute repository.scan : récupération par l'agent, analyse par le lanceur, qui ne reçoit ni jeton ni adresse.
type Repository struct {
	Config config.Config
	Upload Uploader // nil : résultat local seulement (guardian-cli)
}

func (Repository) Type() string { return "repository.scan" }
func (Repository) Capabilities() []string {
	return []string{"git.fetch.v1", "trivy.fs.v1", "syft.dir.v1", "gitleaks.dir.v1"}
}

type parameters struct {
	ConnectionID string `json:"connection_id"`
	Locator      struct {
		ProjectKey string `json:"project_key"`
		Commit     string `json:"commit"`
		Ref        string `json:"ref"`
	} `json:"locator"`
	Profile  string `json:"profile"`
	BundleID string `json:"knowledge_bundle_id"`
}

func (h Repository) Validate(contracts.Job) error {
	if h.Config.Sandbox.Socket == "" {
		return &policy.Error{Code: "LOCAL_POLICY_DENIED", Detail: "aucune sandbox configurée sur cet agent"}
	}
	return nil
}

// Clean supprime les dépôts laissés par un arrêt brutal.
func Clean(workDir string) error {
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return err
	}
	left, err := filepath.Glob(filepath.Join(workDir, "fetch-*"))
	for _, dir := range left {
		err = errors.Join(err, os.RemoveAll(dir))
	}
	return err
}

func (h Repository) Execute(ctx context.Context, job contracts.Job) (any, error) {
	var p parameters
	if err := json.Unmarshal(job.Parameters, &p); err != nil {
		return nil, err
	}
	conn, ok := h.Config.Connection(p.ConnectionID)
	if !ok {
		return nil, &policy.Error{Code: "TARGET_FORBIDDEN", Detail: "connexion hors de la liste locale autorisée"}
	}
	git, err := source.NewGitLab(conn)
	if err != nil {
		return nil, err
	}
	defer git.Close()
	project, err := git.Project(ctx, p.Locator.ProjectKey)
	if err != nil {
		return nil, err
	}
	commit := p.Locator.Commit
	if commit == "" {
		if commit, err = git.Commit(ctx, project, p.Locator.Ref); err != nil {
			return nil, err
		}
	}
	captured := time.Now()
	snapshot, err := git.Fetch(ctx, project, commit, h.Config.WorkDir, job.Limits.MaxInputBytes)
	if err != nil {
		return nil, err
	}
	defer snapshot.Close()

	out, native, err := h.analyse(ctx, snapshot, p.Profile)
	if err != nil {
		return nil, err
	}
	if db := native.Database; db != nil && p.BundleID != InstalledBundle && p.BundleID != db.ID {
		// Une autre base que celle demandée ne répond pas à la question posée.
		for i := range native.Tools {
			if native.Tools[i].Name == "trivy" {
				native.Tools[i].Status, native.Tools[i].Report = sandbox.NoDatabase, nil
			}
		}
		native.Database = nil
	}
	result, sbom := Normalize(commit, captured, out.Paths, out.Warnings, native)
	var artifacts []string
	if h.Upload != nil && sbom != nil {
		if int64(len(sbom)) > job.Limits.MaxArtifactBytes {
			return nil, &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "inventaire au-delà de la taille d'artefact autorisée"}
		}
		id, err := h.Upload.Upload(ctx, job.Ref, "sbom.cdx.json", sbom)
		if err != nil {
			return nil, err
		}
		artifacts = []string{id}
		for i := range result.Scanners {
			if result.Scanners[i].Name == "syft" {
				result.Scanners[i].ArtifactIDs = artifacts
			}
		}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxResult {
		return nil, &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "trop de constats pour un résultat unique"}
	}
	if err := contracts.Validate("results/scan-result.v1.json", raw); err != nil {
		return nil, &policy.Error{Code: "SCANNER_INCOMPATIBLE", Detail: "résultat des outils non conforme au contrat"}
	}
	return executor.Outcome{Result: json.RawMessage(raw), ArtifactIDs: artifacts}, nil
}

// analyse relie les deux frontières par un tube : le dépôt n'est jamais extrait chez l'agent.
func (h Repository) analyse(ctx context.Context, snapshot *source.Snapshot, profile string) (source.Content, sandbox.Result, error) {
	reader, writer := io.Pipe()
	type sent struct {
		content source.Content
		err     error
	}
	done := make(chan sent, 1)
	go func() {
		content, err := snapshot.WriteTar(ctx, writer)
		_ = writer.CloseWithError(err)
		done <- sent{content, err}
	}()
	native, err := sandbox.NewClient(h.Config.Sandbox.Socket).Scan(ctx, profile, reader)
	_ = reader.CloseWithError(io.ErrClosedPipe) // débloque l'écriture si le lanceur a répondu avant la fin
	s := <-done
	var refused *policy.Error
	switch {
	case context.Cause(ctx) != nil:
		return s.content, native, context.Cause(ctx)
	case errors.As(s.err, &refused):
		return s.content, native, refused
	case errors.Is(err, sandbox.ErrInput):
		return s.content, native, &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "dépôt refusé par le lanceur de scanners"}
	case err != nil:
		return s.content, native, &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "lanceur de scanners indisponible", Retryable: true}
	case s.err != nil:
		return s.content, native, &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "transmission au lanceur interrompue", Retryable: true}
	}
	return s.content, native, nil
}
