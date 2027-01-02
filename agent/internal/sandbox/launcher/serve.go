package launcher

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

const (
	idleTimeout   = 30 * time.Second // silence toléré pendant la réception
	answerTimeout = 2 * time.Minute
)

var errCapacity = errors.New("espace disque insuffisant")

func (l *Launcher) database() *sandbox.Database {
	raw, err := os.ReadFile(filepath.Join(l.conf.TrivyDBDir, "db", "metadata.json"))
	var m struct{ UpdatedAt time.Time }
	if err != nil || json.Unmarshal(raw, &m) != nil || m.UpdatedAt.IsZero() {
		return nil
	}
	age := time.Since(m.UpdatedAt)
	// Une date future est aussi suspecte qu'une date ancienne.
	return &sandbox.Database{ID: "trivy-db-" + m.UpdatedAt.UTC().Format("20060102T150405Z"), UpdatedAt: m.UpdatedAt.UTC(), Stale: age > l.conf.MaxDBAge || age < -time.Hour}
}

// room refuse une analyse que le disque ne pourrait pas porter à ses limites : un disque plein toucherait tout l'hôte.
func (l *Launcher) room() error {
	var s unix.Statfs_t
	if err := unix.Statfs(l.conf.StateDir, &s); err != nil {
		return err
	}
	scans, files := uint64(l.conf.Concurrency), uint64(l.conf.MaxFiles)
	bytes := uint64(l.conf.MaxInputBytes) + files*4096 + 3*sandbox.MaxReport
	// Files vaut 0 sur les systèmes de fichiers sans nombre fixe d'inodes.
	if s.Bavail*uint64(s.Bsize) < scans*bytes || (s.Files > 0 && s.Ffree < scans*files) {
		return errCapacity
	}
	return nil
}

type step struct {
	name   string
	argv   []string
	mounts []mount
}

var trivyOptions = []string{"--scanners", "vuln", "--cache-dir", "/cache", "--cache-backend", "memory", "--skip-db-update", "--skip-java-db-update",
	"--offline-scan", "--skip-version-check", "--disable-telemetry", "--list-all-pkgs", "--format", "json", "--quiet"}

// steps est la définition complète d'un profil : rien n'en vient de la demande.
func (l *Launcher) steps(profile string, in mount) []step {
	database := mount{source: l.conf.TrivyDBDir, target: "/cache"}
	if profile == sandbox.SBOMRescan {
		return []step{{"trivy", slices.Concat([]string{"sbom"}, trivyOptions, []string{"/input/" + sandbox.SBOMFile}), []mount{in, database}}}
	}
	return []step{
		{"syft", []string{"-q", "dir:/input", "-o", "cyclonedx-json@1.6"}, []mount{in}},
		{"trivy", slices.Concat([]string{"fs"}, trivyOptions, []string{"/input"}), []mount{in, database}},
		{"gitleaks", []string{"dir", "/input", "--config", "/etc/gitleaks.toml", "--ignore-gitleaks-allow", "--redact=100", "--report-format", "json",
			"--report-path", "-", "--exit-code", "0", "--no-banner", "--log-level", "error"}, []mount{in}},
	}
}

// scan laisse les rapports dans dir/reports. Leur contenu, dérivé d'un dépôt hostile, n'est jamais interprété ici.
func (l *Launcher) scan(ctx context.Context, profile string, archive io.Reader, dir string) (sandbox.Result, error) {
	input, reports := filepath.Join(dir, "input"), filepath.Join(dir, "reports")
	if err := errors.Join(l.room(), os.Mkdir(input, 0o755), os.Mkdir(reports, 0o700)); err != nil {
		return sandbox.Result{}, err
	}
	if err := os.Chmod(input, 0o755); err != nil { // umask du service
		return sandbox.Result{}, err
	}
	limits := Limits{Bytes: l.conf.MaxInputBytes, Files: l.conf.MaxFiles}
	if profile == sandbox.SBOMRescan {
		limits = Limits{Bytes: min(sandbox.MaxSBOM, limits.Bytes), Files: 1}
	}
	ignored, err := extract(ctx, archive, input, limits)
	if err != nil {
		return sandbox.Result{}, err
	}
	if profile == sandbox.SBOMRescan {
		if info, err := os.Lstat(filepath.Join(input, sandbox.SBOMFile)); err != nil || !info.Mode().IsRegular() {
			return sandbox.Result{}, refuse("une seule SBOM est attendue")
		}
	}
	r := sandbox.Result{Profile: profile, Database: l.database(), Warnings: []string{}}
	if ignored {
		r.Warnings = append(r.Warnings, "repository_scanner_config_ignored")
	}
	for _, s := range l.steps(profile, mount{source: input, target: "/input"}) {
		t := sandbox.Tool{Name: s.name, Version: l.tools[s.name].Version, Status: sandbox.NoDatabase}
		if s.name != "trivy" || r.Database != nil {
			start := time.Now()
			err := l.tool(ctx, command{rootfs: l.rootfs(s.name), argv: append([]string{"/bin/" + s.name}, s.argv...), mounts: s.mounts, limit: sandbox.MaxReport}, filepath.Join(reports, s.name+".json"))
			switch {
			case errors.Is(err, errLeak):
				return sandbox.Result{}, err
			case ctx.Err() != nil:
				return sandbox.Result{}, context.Cause(ctx)
			case err == nil:
				t.Status = sandbox.OK
			case errors.Is(err, errTimeout):
				t.Status = sandbox.Timeout
			case errors.Is(err, errOutput):
				t.Status = sandbox.OutputLimit
			default:
				t.Status = sandbox.Failed
			}
			l.log.Info("outil terminé", "outil", s.name, "statut", t.Status, "duree_ms", time.Since(start).Milliseconds())
		}
		// Une base remplacée pendant l'analyse rend son identifiant faux.
		if after := l.database(); s.name == "trivy" && t.Status == sandbox.OK && (after == nil || after.ID != r.Database.ID) {
			l.log.Warn("base remplacée pendant l'analyse")
			t.Status = sandbox.Failed
		}
		r.Tools = append(r.Tools, t)
	}
	return r, nil
}

func (l *Launcher) tool(ctx context.Context, c command, report string) error {
	f, err := os.OpenFile(report, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(l.runner.run(ctx, c, f), f.Close())
}

// upload coupe un envoi trop long ou silencieux : sinon un agent compromis garderait la place indéfiniment.
type upload struct {
	io.Reader
	control *http.ResponseController
	end     time.Time
}

func (u upload) Read(p []byte) (int, error) {
	next := time.Now().Add(idleTimeout)
	if next.After(u.end) {
		next = u.end
	}
	if err := u.control.SetReadDeadline(next); err != nil {
		return 0, err
	}
	n, err := u.Reader.Read(p)
	if err != nil {
		// Le serveur HTTP surveille ensuite le départ du client sur la même connexion : sans échéance.
		_ = u.control.SetReadDeadline(time.Time{})
	}
	return n, err
}

func (l *Launcher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/v1/database" && r.URL.RawQuery == "" {
		l.describe(w)
		return
	}
	profile, known := strings.CutPrefix(r.URL.Path, "/v1/scans/")
	if r.Method != http.MethodPost || !known || (profile != sandbox.SourceStandard && profile != sandbox.SBOMRescan) || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	select {
	case l.queue <- struct{}{}:
		defer func() { <-l.queue }()
	default:
		http.Error(w, "", http.StatusServiceUnavailable)
		return
	}
	dir, err := os.MkdirTemp(filepath.Join(l.conf.StateDir, "work"), "scan-")
	if err != nil {
		http.Error(w, "", http.StatusInternalServerError)
		return
	}
	defer os.RemoveAll(dir)
	control := http.NewResponseController(w)
	result, err := func() (sandbox.Result, error) {
		select {
		case l.slots <- struct{}{}:
			defer func() { <-l.slots }() // rendue avant la réponse : un client qui ne lit pas ne bloque personne
		case <-r.Context().Done():
			return sandbox.Result{}, context.Cause(r.Context())
		}
		return l.scan(r.Context(), profile, upload{r.Body, control, time.Now().Add(l.conf.UploadTimeout)}, dir)
	}()
	_ = control.SetWriteDeadline(time.Now().Add(answerTimeout))
	switch {
	case errors.Is(err, ErrArchive):
		l.log.Warn("archive refusée", "raison", err.Error())
		http.Error(w, "", http.StatusUnprocessableEntity)
	case errors.Is(err, errCapacity):
		l.log.Error("analyse refusée", "raison", err.Error())
		http.Error(w, "", http.StatusServiceUnavailable)
	case err != nil:
		l.log.Error("analyse interrompue", "erreur", err.Error())
		if errors.Is(err, errLeak) {
			select {
			case l.broken <- struct{}{}:
			default:
			}
		}
		http.Error(w, "", http.StatusInternalServerError)
	default:
		w.Header().Set("Content-Type", "application/x-tar")
		if err := answer(w, result, filepath.Join(dir, "reports")); err != nil {
			l.log.Warn("réponse interrompue")
			panic(http.ErrAbortHandler) // le client doit voir une coupure, jamais une fin normale
		}
	}
}

// describe annonce la base installée, lue à chaque demande : un bundle peut être installé sans redémarrage.
func (l *Launcher) describe(w http.ResponseWriter) {
	d := l.database()
	if d == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(d)
}

// answer écrit les rapports puis result.json : son absence trahit une réponse tronquée.
func answer(out io.Writer, r sandbox.Result, reports string) error {
	w := tar.NewWriter(out)
	for _, t := range r.Tools {
		if t.Status != sandbox.OK {
			continue
		}
		if err := func() error {
			f, err := os.Open(filepath.Join(reports, t.Name+".json"))
			if err != nil {
				return err
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				return err
			}
			if err := w.WriteHeader(&tar.Header{Name: t.Name + ".json", Typeflag: tar.TypeReg, Size: info.Size(), Mode: 0o600}); err != nil {
				return err
			}
			_, err = io.Copy(w, f)
			return err
		}(); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := w.WriteHeader(&tar.Header{Name: sandbox.Summary, Typeflag: tar.TypeReg, Size: int64(len(raw)), Mode: 0o600}); err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	return w.Close()
}

// Serve tourne jusqu'à l'annulation de ctx, ou jusqu'à une sandbox indestructible : l'arrêt laisse alors le service
// redémarrer, nettoyer et refaire toutes ses vérifications.
func (l *Launcher) Serve(ctx context.Context) error {
	listener, err := listen(l.conf.Socket, l.conf.AgentUID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		select {
		case <-l.broken:
			cancel(errLeak)
		case <-ctx.Done():
		}
	}()
	server := &http.Server{Handler: l, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx }, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	// Attendre la fin des analyses annulées : aucune sandbox ne survit à l'arrêt.
	for range cap(l.slots) {
		l.slots <- struct{}{}
	}
	if err := l.runner.clean(); err != nil {
		return err
	}
	if cause := context.Cause(ctx); errors.Is(cause, errLeak) {
		return cause
	}
	return nil
}
