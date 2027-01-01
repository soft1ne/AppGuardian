package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/isolate"
	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// InstalledBundle demande la base présente dans la zone, quelle qu'elle soit ; son identifiant réel figure dans le résultat.
const InstalledBundle = "installed"

// Uploader publie un fichier comme artefact, sous le bail de la tentative.
type Uploader interface {
	Upload(ctx context.Context, ref contracts.Ref, key, path string) (id string, err error)
}

// connectionCapabilities annonce les connexions de cet agent : le serveur ne lui confie que les missions qui les concernent.
func connectionCapabilities(c config.Config) []string {
	var out []string
	for _, name := range c.Security.AllowedConnections {
		if conn := c.Connections[name]; conn.Kind == config.Git {
			out = append(out, "connection."+conn.ID)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func limits(c config.Config, job contracts.Job, file int64) isolate.Limits {
	return isolate.Limits{Memory: c.Sandbox.HelperMemoryBytes, FileBytes: file, CPUSeconds: max(job.Limits.CPUSeconds, 1)}
}

// Repository exécute repository.scan : récupération par un processus isolé, analyse par le lanceur, qui ne reçoit ni jeton ni adresse,
// puis normalisation par un second processus isolé. L'agent lui-même ne lit jamais le contenu d'un dépôt.
type Repository struct {
	Config config.Config
	Upload Uploader
}

func (Repository) Type() string { return "repository.scan" }
func (h Repository) Capabilities() []string {
	return append([]string{"git.fetch.v1", "trivy.fs.v1", "syft.dir.v1", "gitleaks.dir.v1"}, connectionCapabilities(h.Config)...)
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

// Clean supprime les fichiers laissés par un arrêt brutal.
func Clean(workDir string) error {
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return err
	}
	var err error
	for _, pattern := range []string{"mission-*", "fetch-*"} {
		left, _ := filepath.Glob(filepath.Join(workDir, pattern))
		for _, dir := range left {
			err = errors.Join(err, os.RemoveAll(dir))
		}
	}
	return err
}

func connection(c config.Config, id string) (config.Connection, error) {
	conn, ok := c.Connection(id)
	if !ok {
		return conn, &policy.Error{Code: "TARGET_FORBIDDEN", Detail: "connexion hors de la liste locale autorisée"}
	}
	return conn, nil
}

func (h Repository) Execute(ctx context.Context, job contracts.Job) (any, error) {
	var p parameters
	if err := json.Unmarshal(job.Parameters, &p); err != nil {
		return nil, err
	}
	conn, err := connection(h.Config, p.ConnectionID)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(h.Config.WorkDir, "mission-")
	if err != nil {
		return nil, &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "espace de travail indisponible", Retryable: true}
	}
	defer os.RemoveAll(dir) // y compris ce qu'un processus tué n'a pas effacé

	fetched, reports, err := h.scan(ctx, job, p, conn, dir)
	if err != nil {
		return nil, err
	}
	defer reports.Close()
	var n normalized
	err = isolate.Run(ctx, "normalize", limits(h.Config, job, job.Limits.MaxArtifactBytes), normalizeRequest{fetched, p.Profile, p.BundleID, dir, job.Limits.MaxArtifactBytes}, reports, nil, &n)
	if err != nil {
		return nil, err
	}
	r := n.Result
	if p.Locator.Ref != "" {
		r.Snapshot.RequestedRef = &p.Locator.Ref
	}
	if h.Upload == nil {
		return nil, &policy.Error{Code: "LOCAL_POLICY_DENIED", Detail: "une analyse ne peut être publiée que par l'agent"}
	}
	id, err := h.Upload.Upload(ctx, job.Ref, inventoryFile, filepath.Join(dir, inventoryFile))
	if err != nil {
		return nil, err
	}
	r.Artifacts.Inventory = id
	artifacts := []string{id}
	if n.SBOM {
		if id, err = h.Upload.Upload(ctx, job.Ref, sbomFile, filepath.Join(dir, sbomFile)); err != nil {
			return nil, err
		}
		r.Artifacts.SBOM = &id
		artifacts = append(artifacts, id)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if err := contracts.Validate("results/scan-result.v2.json", raw); err != nil {
		return nil, &policy.Error{Code: "SCANNER_INCOMPATIBLE", Detail: "résultat des outils non conforme au contrat"}
	}
	return executor.Outcome{Result: json.RawMessage(raw), ArtifactIDs: artifacts}, nil
}

// scan relie la récupération au lanceur par un tube : le dépôt n'est jamais extrait chez l'agent.
func (h Repository) scan(ctx context.Context, job contracts.Job, p parameters, conn config.Connection, dir string) (f Fetched, reports io.ReadCloser, err error) {
	reader, writer := io.Pipe()
	defer func() { _ = reader.CloseWithError(io.ErrClosedPipe) }()
	var fetchError atomic.Pointer[error]
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := isolate.Run(ctx, "fetch", limits(h.Config, job, job.Limits.MaxInputBytes), fetchRequest{conn, p.Locator.ProjectKey, p.Locator.Commit, p.Locator.Ref, dir, job.Limits.MaxInputBytes}, nil, writer, &f)
		if err != nil {
			fetchError.Store(&err)
		}
		// Un flux interrompu se termine par une erreur : le lanceur refuse l'archive tronquée au lieu d'analyser un dépôt partiel.
		_ = writer.CloseWithError(err)
	}()
	// La place du lanceur n'est demandée qu'une fois le téléchargement fini.
	archive := bufio.NewReaderSize(reader, 64<<10)
	_, _ = archive.Peek(1)
	if failed := fetchError.Load(); failed != nil {
		<-done
		return f, nil, *failed
	}
	reports, err = sandbox.NewClient(h.Config.Sandbox.Socket).Scan(ctx, p.Profile, archive)
	if err != nil {
		cause := fetchError.Load() // relevé avant de fermer le tube, ce qui ferait échouer la récupération à son tour
		_ = reader.CloseWithError(io.ErrClosedPipe)
		<-done
		switch {
		case context.Cause(ctx) != nil:
			return f, nil, context.Cause(ctx)
		case cause != nil:
			return f, nil, *cause
		case errors.Is(err, sandbox.ErrInput):
			return f, nil, &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "dépôt refusé par le lanceur de scanners"}
		}
		return f, nil, &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "lanceur de scanners indisponible", Retryable: true}
	}
	<-done
	if failed := fetchError.Load(); failed != nil {
		_ = reports.Close()
		return f, nil, *failed
	}
	return f, reports, nil
}

// Connection exécute connection.verify : lecture seule, limitée aux dépôts de la configuration locale.
type Connection struct{ Config config.Config }

func (Connection) Type() string                 { return "connection.verify" }
func (h Connection) Capabilities() []string     { return connectionCapabilities(h.Config) }
func (Connection) Validate(contracts.Job) error { return nil }

func (h Connection) Execute(ctx context.Context, job contracts.Job) (any, error) {
	var p parameters
	if err := json.Unmarshal(job.Parameters, &p); err != nil {
		return nil, err
	}
	conn, err := connection(h.Config, p.ConnectionID)
	if err != nil {
		return nil, err
	}
	var v json.RawMessage
	if err := isolate.Run(ctx, "verify", limits(h.Config, job, 1<<20), verifyRequest{conn}, nil, nil, &v); err != nil {
		return nil, err
	}
	if err := contracts.Validate("results/connection.verify.v1.json", v); err != nil {
		return nil, &policy.Error{Code: "INVALID_INPUT", Detail: "réponse de l'hôte Git hors contrat"}
	}
	return v, nil
}
