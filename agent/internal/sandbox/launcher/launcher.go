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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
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
	UploadTimeout time.Duration `yaml:"upload_timeout"`
	MaxDBAge      time.Duration `yaml:"max_db_age"`
	Concurrency   int           `yaml:"concurrency"`
}

func LoadConfig(file string) (Config, error) {
	if err := trusted(file); err != nil {
		return Config{}, err
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return Config{}, err
	}
	c := Config{MaxInputBytes: 512 << 20, MaxFiles: 200_000, MemoryBytes: 3 << 30, ToolTimeout: 5 * time.Minute, UploadTimeout: 5 * time.Minute, MaxDBAge: 7 * 24 * time.Hour, Concurrency: 1}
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
	if c.AgentUID <= 0 || c.MaxInputBytes <= 0 || c.MaxFiles <= 0 || c.MemoryBytes < 256<<20 || c.ToolTimeout <= 0 || c.UploadTimeout <= 0 || c.MaxDBAge <= 0 || c.Concurrency < 1 {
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
	slots  chan struct{} // analyses en cours
	queue  chan struct{} // demandes admises, attente et réponse comprises
	broken chan struct{} // reçoit un signal si une sandbox n'a pas pu être détruite
}

// maxWaiting borne les demandes en attente au-delà de celles qui s'exécutent.
const maxWaiting = 8

// gitleaksConfig fige les règles : sans ce fichier, Gitleaks lirait celles du dépôt analysé.
const gitleaksConfig = "title = \"AppGuardian\"\n[extend]\nuseDefault = true\n"

// New vérifie les outils et le confinement. Une seule anomalie interdit le démarrage.
func New(ctx context.Context, c Config, log *slog.Logger) (*Launcher, error) {
	l := &Launcher{conf: c, log: log, slots: make(chan struct{}, c.Concurrency), queue: make(chan struct{}, c.Concurrency+maxWaiting), broken: make(chan struct{}, 1),
		runner: runner{runsc: c.Runsc, state: filepath.Join(c.StateDir, "run"), memory: c.MemoryBytes, timeout: c.ToolTimeout}}
	if err := json.Unmarshal(pinned, &l.tools); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	// Ce service est root : rien de ce qu'il exécute, monte ou crée ne doit être remplaçable par un autre compte.
	for _, path := range []string{c.StateDir, c.Runsc, c.ToolsDir, c.TrivyDBDir, filepath.Dir(c.Socket)} {
		if err := trusted(path); err != nil {
			return nil, fmt.Errorf("chemin non sûr : %w", err)
		}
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
	if err := l.verifyMemory(ctx); err != nil {
		return nil, fmt.Errorf("limites de ressources inopérantes, démarrage refusé : %w", err)
	}
	if v, err := l.runner.output("--version"); err == nil {
		log.Info("gVisor vérifié", "gvisor", strings.Join(strings.Fields(v), " "))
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
	var out bytes.Buffer
	if err := l.runner.run(ctx, command{rootfs: l.rootfs("probe"), argv: append([]string{"/bin/probe", "probe"}, targets...),
		mounts: []mount{{source: input, target: "/input"}, {source: input, target: "/cache"}}, limit: 1 << 20}, &out); err != nil {
		return fmt.Errorf("sonde non exécutée : %w", err)
	}
	return checkProbe(out.Bytes())
}

func (l *Launcher) verifyMemory(ctx context.Context) error {
	return checkMemory(ctx, l.runner, func(argv ...string) command {
		return command{rootfs: l.rootfs("probe"), argv: append([]string{"/bin/probe"}, argv...), limit: 1024}
	})
}

// checkMemory prouve que la limite mémoire du noyau s'applique : sans cgroup opérant, un scanner pourrait épuiser l'hôte.
func checkMemory(ctx context.Context, r runner, probe func(argv ...string) command) error {
	r.memory, r.timeout = 192<<20, time.Minute
	allocate := func(size string) (string, error) {
		var out bytes.Buffer
		err := r.run(ctx, probe("probe", allocation+size), &out)
		return out.String(), err
	}
	// Témoin : une petite allocation aboutit, donc l'échec suivant vient bien de la limite.
	if out, err := allocate("16777216"); err != nil || out != allocated {
		return fmt.Errorf("témoin non exécuté : %w", errors.Join(err, errExit))
	}
	if out, err := allocate("1073741824"); !errors.Is(err, errExit) || out != "" {
		return errors.New("1 Gio alloué sous une limite de 192 Mio")
	}
	return nil
}
