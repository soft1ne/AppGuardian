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
	"time"

	"github.com/soft1ne/appguardian/agent/internal/api"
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

// Storage échange des fichiers avec le serveur, sous le bail de la tentative.
type Storage interface {
	Uploader
	Download(ctx context.Context, ref contracts.Ref, artifactID, path, sha256 string, size int64) error
}

// ConnectionCapabilities annonce les connexions de cet agent : le serveur ne lui confie que les missions qui les concernent.
func ConnectionCapabilities(c config.Config) []string {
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
	return append([]string{"git.fetch.v1", "trivy.fs.v1", "syft.dir.v1", "gitleaks.dir.v1"}, ConnectionCapabilities(h.Config)...)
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
	if n.Python {
		if err := h.python(ctx, job, dir, &r); err != nil {
			return nil, err
		}
	}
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

// python cherche les failles sous les autres formes des noms Python. Sans cette seconde lecture, la couverture n'est que partielle.
func (h Repository) python(ctx context.Context, job contracts.Job, dir string, r *Result) error {
	i := slices.IndexFunc(r.Scanners, func(s Scanner) bool { return s.Name == "trivy" && s.Status != failed && s.Knowledge != nil })
	if i < 0 {
		return nil
	}
	document, err := os.Open(filepath.Join(dir, sbomFile))
	if err != nil {
		return err
	}
	defer document.Close()
	_, reports, err := rescan(ctx, h.Config, job, document, dir, true)
	if err == nil {
		defer reports.Close()
		var counts Counts
		if err = isolate.Run(ctx, "complement", limits(h.Config, job, job.Limits.MaxArtifactBytes), evaluateRequest{BundleID: r.Scanners[i].Knowledge.BundleID, Dir: dir, MaxArtifact: job.Limits.MaxArtifactBytes}, reports, nil, &counts); err == nil {
			r.Counts = counts
			return nil
		}
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if e := (*policy.Error)(nil); errors.As(err, &e) && e.Retryable {
		return err
	}
	if _, missing := os.Stat(filepath.Join(dir, inventoryFile)); missing != nil {
		return err
	}
	r.Scanners[i].Status = partial
	r.Warnings = append(r.Warnings, "python_names_not_evaluated")
	return nil
}

// rescan fait préparer une SBOM par un processus isolé, puis évaluer par le lanceur.
func rescan(ctx context.Context, c config.Config, job contracts.Job, document io.Reader, dir string, onlyPython bool) (p Prepared, reports io.ReadCloser, err error) {
	path := filepath.Join(dir, "prepared.tar")
	archive, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		return p, nil, err
	}
	defer archive.Close()
	if err := isolate.Run(ctx, "prepare", limits(c, job, 256<<20), prepareRequest{dir, onlyPython}, document, archive, &p); err != nil {
		return p, nil, err
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return p, nil, err
	}
	reports, err = sandbox.NewClient(c.Sandbox.Socket).Scan(ctx, sandbox.SBOMRescan, archive)
	switch {
	case err == nil:
		return p, reports, nil
	case context.Cause(ctx) != nil:
		return p, nil, context.Cause(ctx)
	case errors.Is(err, sandbox.ErrInput):
		return p, nil, &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "SBOM refusée par le lanceur de scanners"}
	}
	return p, nil, &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "lanceur de scanners indisponible", Retryable: true}
}

// Rescan exécute sbom.rescan : aucune connexion Git, aucun dépôt, seulement une SBOM déjà conservée par le serveur.
type Rescan struct {
	Config config.Config
	Store  Storage
}

func (Rescan) Type() string                     { return "sbom.rescan" }
func (Rescan) Capabilities() []string           { return []string{"trivy.sbom.v1"} }
func (h Rescan) Validate(j contracts.Job) error { return Repository{Config: h.Config}.Validate(j) }

func (h Rescan) Execute(ctx context.Context, job contracts.Job) (any, error) {
	var p struct {
		ArtifactID string `json:"sbom_artifact_id"`
		SHA256     string `json:"sbom_sha256"`
		Size       int64  `json:"sbom_size_bytes"`
		BundleID   string `json:"knowledge_bundle_id"`
	}
	if err := json.Unmarshal(job.Parameters, &p); err != nil {
		return nil, err
	}
	if p.Size > job.Limits.MaxInputBytes {
		return nil, &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "SBOM plus grande que la limite locale"}
	}
	dir, err := os.MkdirTemp(h.Config.WorkDir, "mission-")
	if err != nil {
		return nil, &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "espace de travail indisponible", Retryable: true}
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "input.json")
	if err := h.Store.Download(ctx, job.Ref, p.ArtifactID, path, p.SHA256, p.Size); err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		return nil, &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "SBOM indisponible ou différente de celle annoncée", Retryable: true}
	}
	document, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer document.Close()
	prepared, reports, err := rescan(ctx, h.Config, job, document, dir, false)
	if err != nil {
		return nil, err
	}
	defer reports.Close()
	var e Evaluation
	if err := isolate.Run(ctx, "evaluate", limits(h.Config, job, job.Limits.MaxArtifactBytes), evaluateRequest{prepared, p.BundleID, dir, job.Limits.MaxArtifactBytes}, reports, nil, &e); err != nil {
		return nil, err
	}
	e.SHA256 = p.SHA256
	if e.Artifacts.Inventory, err = h.Store.Upload(ctx, job.Ref, inventoryFile, filepath.Join(dir, inventoryFile)); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if err := contracts.Validate("results/sbom-evaluation.v1.json", raw); err != nil {
		return nil, &policy.Error{Code: "SCANNER_INCOMPATIBLE", Detail: "évaluation non conforme au contrat"}
	}
	return executor.Outcome{Result: json.RawMessage(raw), ArtifactIDs: []string{e.Artifacts.Inventory}}, nil
}

// InstalledDatabase interroge le lanceur à chaque signal de présence. Une base illisible est tue : le serveur la signalera absente.
func InstalledDatabase(c config.Config) func(context.Context) api.Database {
	if c.Sandbox.Socket == "" {
		return nil
	}
	client := sandbox.NewClient(c.Sandbox.Socket)
	return func(ctx context.Context) api.Database {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		d, err := client.Database(ctx)
		if err != nil || d == nil {
			return api.Database{}
		}
		return api.Database{ID: d.ID, UpdatedAt: d.UpdatedAt}
	}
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
func (h Connection) Capabilities() []string     { return ConnectionCapabilities(h.Config) }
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
