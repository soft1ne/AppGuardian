// Package launcher exécute les scanners épinglés sous gVisor. C'est le seul composant privilégié de la zone :
// il n'a ni jeton, ni secret, ni accès au serveur, et n'écoute que sur un socket Unix.
package launcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"

	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

//go:embed tools.json
var pinned []byte

type Config struct {
	Socket        string        `yaml:"socket"`
	AgentUID      int           `yaml:"agent_uid"`
	Runsc         string        `yaml:"runsc"`
	ToolsDir      string        `yaml:"tools_dir"`
	TrivyDBDir    string        `yaml:"trivy_db_dir"`
	StateDir      string        `yaml:"state_dir"`
	MaxInputBytes int64         `yaml:"max_input_bytes"`
	MaxFiles      int           `yaml:"max_files"`
	MemoryBytes   int64         `yaml:"memory_bytes"`
	ToolTimeout   time.Duration `yaml:"tool_timeout"`
	MaxDBAge      time.Duration `yaml:"max_db_age"`
	Concurrency   int           `yaml:"concurrency"`
}

func LoadConfig(file string) (Config, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return Config{}, err
	}
	c := Config{MaxInputBytes: 512 << 20, MaxFiles: 200_000, MemoryBytes: 3 << 30, ToolTimeout: 5 * time.Minute, MaxDBAge: 7 * 24 * time.Hour, Concurrency: 1}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("configuration illisible : %w", err)
	}
	for _, p := range []string{c.Socket, c.Runsc, c.ToolsDir, c.TrivyDBDir, c.StateDir} {
		if !filepath.IsAbs(p) {
			return Config{}, errors.New("socket, runsc, tools_dir, trivy_db_dir et state_dir doivent être des chemins absolus")
		}
	}
	if c.AgentUID <= 0 || c.MaxInputBytes <= 0 || c.MaxFiles <= 0 || c.MemoryBytes < 256<<20 || c.ToolTimeout <= 0 || c.MaxDBAge <= 0 || c.Concurrency < 1 {
		return Config{}, errors.New("agent_uid (non root) et des limites positives sont obligatoires")
	}
	return c, nil
}

type tool struct {
	Version string            `json:"version"`
	SHA256  map[string]string `json:"sha256"`
}

type Launcher struct {
	conf   Config
	log    *slog.Logger
	tools  map[string]tool
	runner runner
	slots  chan struct{}
}

// gitleaksConfig fige les règles : sans ce fichier, Gitleaks lirait celles du dépôt analysé.
const gitleaksConfig = "title = \"AppGuardian\"\n[extend]\nuseDefault = true\n"

// New vérifie les outils et le confinement. Une seule anomalie interdit le démarrage.
func New(ctx context.Context, c Config, log *slog.Logger) (*Launcher, error) {
	l := &Launcher{conf: c, log: log, slots: make(chan struct{}, c.Concurrency),
		runner: runner{runsc: c.Runsc, state: filepath.Join(c.StateDir, "run"), memory: c.MemoryBytes, timeout: c.ToolTimeout}}
	if err := json.Unmarshal(pinned, &l.tools); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	for _, name := range []string{"work", "rootfs"} {
		dir := filepath.Join(c.StateDir, name)
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if err := l.runner.clean(); err != nil {
		return nil, err
	}
	for name, t := range l.tools {
		if err := l.install(name, filepath.Join(c.ToolsDir, name), t.SHA256[runtime.GOARCH]); err != nil {
			return nil, fmt.Errorf("outil %s : %w", name, err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if err := l.install("probe", self, ""); err != nil {
		return nil, err
	}
	if err := l.verify(ctx, nil); err != nil {
		return nil, fmt.Errorf("confinement insuffisant, démarrage refusé : %w", err)
	}
	return l, nil
}

func (l *Launcher) rootfs(name string) string { return filepath.Join(l.conf.StateDir, "rootfs", name) }

// install copie l'outil puis contrôle la copie : l'original peut changer ensuite sans effet.
func (l *Launcher) install(name, source, sum string) error {
	root := l.rootfs(name)
	for _, dir := range []string{"bin", "etc", "proc", "tmp", "input", "cache", "dev", "sys"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			return err
		}
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(filepath.Join(root, "bin", name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if closed := out.Close(); err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	if name != "probe" && (sum == "" || hex.EncodeToString(h.Sum(nil)) != sum) {
		return errors.New("empreinte différente de celle épinglée")
	}
	if name == "gitleaks" {
		return os.WriteFile(filepath.Join(root, "etc", "gitleaks.toml"), []byte(gitleaksConfig), 0o644)
	}
	return nil
}

// verify lance la sonde avec les mêmes montages qu'un vrai scan.
func (l *Launcher) verify(ctx context.Context, targets []string) error {
	input, err := os.MkdirTemp(filepath.Join(l.conf.StateDir, "work"), "probe-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(input)
	if err := os.Chmod(input, 0o755); err != nil {
		return err
	}
	out, err := l.runner.run(ctx, command{rootfs: l.rootfs("probe"), argv: append([]string{"/bin/probe", "probe"}, targets...),
		mounts: []mount{{input, "/input"}, {input, "/cache"}}, limit: 1 << 20})
	if err != nil {
		return fmt.Errorf("sonde non exécutée : %w", err)
	}
	var p Probe
	if err := json.Unmarshal(out, &p); err != nil {
		return err
	}
	kernel, err := os.ReadFile("/proc/version")
	if err != nil {
		return err
	}
	return p.Check(string(bytes.TrimSpace(kernel)))
}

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

func (l *Launcher) scan(ctx context.Context, archive io.Reader) (sandbox.Result, error) {
	input, err := os.MkdirTemp(filepath.Join(l.conf.StateDir, "work"), "scan-")
	if err != nil {
		return sandbox.Result{}, err
	}
	defer os.RemoveAll(input)
	ignored, err := extract(archive, input, Limits{Bytes: l.conf.MaxInputBytes, Files: l.conf.MaxFiles})
	if err != nil {
		return sandbox.Result{}, err
	}
	if err := os.Chmod(input, 0o755); err != nil {
		return sandbox.Result{}, err
	}
	r := sandbox.Result{Profile: sandbox.SourceStandard, Database: l.database(), Warnings: []string{}}
	if ignored {
		r.Warnings = append(r.Warnings, "repository_scanner_config_ignored")
	}
	in := mount{input, "/input"}
	for _, s := range []struct {
		name   string
		argv   []string
		mounts []mount
	}{
		{"syft", []string{"-q", "dir:/input", "-o", "cyclonedx-json@1.6"}, []mount{in}},
		{"trivy", []string{"fs", "--scanners", "vuln", "--cache-dir", "/cache", "--cache-backend", "memory", "--skip-db-update", "--skip-java-db-update",
			"--offline-scan", "--skip-version-check", "--list-all-pkgs", "--format", "json", "--quiet", "/input"}, []mount{in, {l.conf.TrivyDBDir, "/cache"}}},
		{"gitleaks", []string{"dir", "/input", "--config", "/etc/gitleaks.toml", "--ignore-gitleaks-allow", "--redact=100", "--report-format", "json",
			"--report-path", "-", "--exit-code", "0", "--no-banner", "--log-level", "error"}, []mount{in}},
	} {
		t := sandbox.Tool{Name: s.name, Version: l.tools[s.name].Version, Status: sandbox.NoDatabase}
		if s.name != "trivy" || r.Database != nil {
			start := time.Now()
			t.Report, err = l.runner.run(ctx, command{rootfs: l.rootfs(s.name), argv: append([]string{"/bin/" + s.name}, s.argv...), mounts: s.mounts, limit: sandbox.MaxReport})
			switch {
			case ctx.Err() != nil:
				return sandbox.Result{}, ctx.Err()
			case err == nil && json.Valid(t.Report):
				t.Status = sandbox.OK
			case errors.Is(err, errTimeout):
				t.Status = sandbox.Timeout
			case errors.Is(err, errOutput):
				t.Status = sandbox.OutputLimit
			default:
				t.Status, t.Report = sandbox.Failed, nil
			}
			l.log.Info("outil terminé", "outil", s.name, "statut", t.Status, "duree_ms", time.Since(start).Milliseconds())
		}
		r.Tools = append(r.Tools, t)
	}
	return r, nil
}

func (l *Launcher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/scans/"+sandbox.SourceStandard || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	select {
	case l.slots <- struct{}{}:
		defer func() { <-l.slots }()
	case <-r.Context().Done():
		return
	}
	result, err := l.scan(r.Context(), r.Body)
	switch {
	case errors.Is(err, ErrArchive):
		l.log.Warn("archive refusée", "raison", err.Error())
		http.Error(w, "", http.StatusUnprocessableEntity)
	case err != nil:
		l.log.Error("analyse interrompue", "erreur", err.Error())
		http.Error(w, "", http.StatusInternalServerError)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	}
}

// Serve n'accepte que l'utilisateur de l'agent, vérifié par le noyau à chaque connexion.
func (l *Launcher) Serve(ctx context.Context) error {
	if err := os.Remove(l.conf.Socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", l.conf.Socket)
	if err != nil {
		return err
	}
	// Le contrôle réel est l'UID du pair ; le mode évite seulement des connexions inutiles.
	if err := errors.Join(os.Chown(l.conf.Socket, l.conf.AgentUID, -1), os.Chmod(l.conf.Socket, 0o600)); err != nil {
		return err
	}
	server := &http.Server{Handler: l, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(&peers{Listener: listener, uid: l.conf.AgentUID}); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	// Attendre la fin des analyses annulées : aucune sandbox ne survit à l'arrêt.
	for range cap(l.slots) {
		l.slots <- struct{}{}
	}
	return l.runner.clean()
}

type peers struct {
	net.Listener
	uid int
}

func (p *peers) Accept() (net.Conn, error) {
	for {
		c, err := p.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if peerUID(c) == p.uid {
			return c, nil
		}
		_ = c.Close()
	}
}

func peerUID(c net.Conn) int {
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	_ = raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			uid = int(cred.Uid)
		}
	})
	return uid
}
