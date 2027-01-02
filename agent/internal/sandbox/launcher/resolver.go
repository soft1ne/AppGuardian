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
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/soft1ne/appguardian/agent/internal/deps"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// runtimes.json épingle l'arbre complet de chaque environnement extrait par export-runtimes.sh.
//
//go:embed runtimes.json
var pinnedRuntimes []byte

// ResolverConfig est celle d'un service distinct du lanceur de scanners : autre socket, autres dossiers, aucune base (ADR-035).
type ResolverConfig struct {
	Socket      string `yaml:"socket"`
	AgentUID    int    `yaml:"agent_uid"`
	Runsc       string `yaml:"runsc"`
	RuntimesDir string `yaml:"runtimes_dir"`
	RelaySocket string `yaml:"relay_socket"`
	// RelayExceptionSocket : vide, aucune exception au délai de prudence n'est honorée dans cette zone.
	RelayExceptionSocket string        `yaml:"relay_exception_socket"`
	StateDir             string        `yaml:"state_dir"`
	MemoryBytes          int64         `yaml:"memory_bytes"`
	Timeout              time.Duration `yaml:"timeout"`
}

func LoadResolverConfig(file string) (ResolverConfig, error) {
	c := ResolverConfig{MemoryBytes: 2 << 30, Timeout: 4 * time.Minute}
	if err := trusted(file); err != nil {
		return c, err
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return c, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("configuration illisible : %w", err)
	}
	for _, p := range []string{c.Socket, c.Runsc, c.RuntimesDir, c.RelaySocket, c.StateDir} {
		if !filepath.IsAbs(p) {
			return c, errors.New("socket, runsc, runtimes_dir, relay_socket et state_dir doivent être des chemins absolus")
		}
	}
	if c.AgentUID <= 0 || c.MemoryBytes < 512<<20 || c.Timeout <= 0 || (c.RelayExceptionSocket != "" && !filepath.IsAbs(c.RelayExceptionSocket)) {
		return c, errors.New("agent_uid (non root), une mémoire d'au moins 512 Mio et une durée positive sont obligatoires")
	}
	return c, nil
}

type Resolver struct {
	conf   ResolverConfig
	log    *slog.Logger
	runner runner
	slot   chan struct{}
	queue  chan struct{}
	broken chan struct{}
}

// NewResolver vérifie les environnements et le confinement. Une seule anomalie interdit le démarrage.
func NewResolver(ctx context.Context, c ResolverConfig, log *slog.Logger) (*Resolver, error) {
	r := &Resolver{conf: c, log: log, slot: make(chan struct{}, 1), queue: make(chan struct{}, 1+maxWaiting), broken: make(chan struct{}, 1),
		runner: runner{runsc: c.Runsc, state: filepath.Join(c.StateDir, "run"), memory: c.MemoryBytes, timeout: c.Timeout, relay: true}}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	for _, path := range []string{c.StateDir, c.Runsc, c.RuntimesDir, filepath.Dir(c.Socket)} {
		if err := trusted(path); err != nil {
			return nil, fmt.Errorf("chemin non sûr : %w", err)
		}
	}
	for _, name := range []string{"work", "guardian"} {
		dir := filepath.Join(c.StateDir, name)
		if err := errors.Join(os.RemoveAll(dir), os.Mkdir(dir, 0o755), os.Chmod(dir, 0o755)); err != nil {
			return nil, err
		}
	}
	if err := r.runner.clean(); err != nil {
		return nil, err
	}
	var sums map[string]map[string]string
	if err := json.Unmarshal(pinnedRuntimes, &sums); err != nil {
		return nil, err
	}
	for name, by := range sums {
		sum, err := TreeSum(filepath.Join(c.RuntimesDir, name))
		if err != nil {
			return nil, fmt.Errorf("environnement %s : %w", name, err)
		}
		if sum != by[runtime.GOARCH] {
			return nil, fmt.Errorf("environnement %s : empreinte différente de celle épinglée", name)
		}
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(c.StateDir, "guardian", "guardian-sandbox"), raw, 0o755); err != nil { //nolint:gosec // exécuté par le compte de la sandbox
		return nil, err
	}
	for name := range sums {
		if err := r.verify(ctx, name); err != nil {
			return nil, fmt.Errorf("confinement insuffisant, démarrage refusé : %w", err)
		}
	}
	if err := checkMemory(ctx, r.runner, func(argv ...string) command { return r.command("npm", nil, "", argv...) }); err != nil {
		return nil, fmt.Errorf("limites de ressources inopérantes, démarrage refusé : %w", err)
	}
	return r, nil
}

// TreeSum résume un arbre : nature, droits, contenu de chaque entrée. Tout doit appartenir à root.
func TreeSum(root string) (string, error) {
	h := sha256.New()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Sys().(*syscall.Stat_t).Uid != 0 {
			return fmt.Errorf("%s n'appartient pas à root", path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		content := ""
		switch mode := info.Mode(); {
		case mode.IsDir():
		case mode&fs.ModeSymlink != 0:
			if content, err = os.Readlink(path); err != nil {
				return err
			}
			fmt.Fprintf(h, "l %q %q\n", rel, content)
			return nil
		case mode.IsRegular():
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			sum := sha256.New()
			if _, err := io.Copy(sum, f); err != nil {
				return err
			}
			content = hex.EncodeToString(sum.Sum(nil))
		default:
			return fmt.Errorf("%s : type de fichier inattendu", path)
		}
		fmt.Fprintf(h, "%v %q %s\n", info.Mode(), rel, content)
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)), err
}

func (r *Resolver) command(runtime string, mounts []mount, socket string, argv ...string) command {
	mounts = append(mounts, mount{source: filepath.Join(r.conf.StateDir, "guardian"), target: "/guardian", exec: true})
	if socket != "" {
		mounts = append(mounts, mount{source: socket, target: insideRelay})
	}
	return command{rootfs: filepath.Join(r.conf.RuntimesDir, runtime), argv: append([]string{"/guardian/guardian-sandbox"}, argv...), mounts: mounts, limit: 2 * sandbox.MaxDependencyFile}
}

// verify lance la sonde dans la position exacte d'une résolution, relais compris.
func (r *Resolver) verify(ctx context.Context, runtime string) error {
	dir, err := r.room(nil)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var out bytes.Buffer
	if err := r.runner.run(ctx, r.command(runtime, []mount{{source: dir, target: "/input"}}, r.conf.RelaySocket, "probe"), &out); err != nil {
		return fmt.Errorf("sonde non exécutée : %w", err)
	}
	return checkProbe(out.Bytes(), "/guardian", insideRelay)
}

// room crée le dossier d'entrée, lisible par la sandbox et modifiable par root seul.
func (r *Resolver) room(request []byte) (string, error) {
	dir, err := os.MkdirTemp(filepath.Join(r.conf.StateDir, "work"), "resolution-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // lu par le compte de la sandbox
		return dir, err
	}
	if request != nil {
		err = os.WriteFile(filepath.Join(dir, "request.json"), request, 0o644) //nolint:gosec // idem
	}
	return dir, err
}

func valid(q sandbox.Resolution) bool {
	return deps.Known(q.Ecosystem) && deps.ValidName(q.Ecosystem, q.Package) && deps.ValidVersion(q.Version) && (q.Ecosystem == "composer") == (q.PHP != "") && (q.PHP == "" || deps.ValidVersion(q.PHP)) &&
		len(q.Manifest) > 0 && len(q.Manifest) <= sandbox.MaxDependencyFile && len(q.Lock) > 0 && len(q.Lock) <= sandbox.MaxDependencyFile
}

func (r *Resolver) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	if q.Method != http.MethodPost || q.URL.Path != "/v1/resolutions" || q.URL.RawQuery != "" {
		http.NotFound(w, q)
		return
	}
	select {
	case r.queue <- struct{}{}:
		defer func() { <-r.queue }()
	default:
		http.Error(w, "", http.StatusServiceUnavailable)
		return
	}
	control := http.NewResponseController(w)
	dec := json.NewDecoder(io.LimitReader(upload{q.Body, control, time.Now().Add(time.Minute)}, 3*sandbox.MaxDependencyFile))
	dec.DisallowUnknownFields()
	var request sandbox.Resolution
	if dec.Decode(&request) != nil || !valid(request) {
		http.Error(w, "", http.StatusUnprocessableEntity)
		return
	}
	_ = control.SetReadDeadline(time.Time{})
	select {
	case r.slot <- struct{}{}:
	case <-q.Context().Done():
		return
	}
	out, err := r.resolve(q.Context(), request)
	<-r.slot
	_ = control.SetWriteDeadline(time.Now().Add(answerTimeout))
	if err != nil {
		r.log.Error("résolution interrompue", "erreur", err.Error())
		if errors.Is(err, errLeak) {
			select {
			case r.broken <- struct{}{}:
			default:
			}
		}
		http.Error(w, "", http.StatusInternalServerError)
		return
	}
	r.log.Info("résolution terminée", "paquet", request.Ecosystem+":"+request.Package, "version", request.Version, "etat", out.State, "exception", request.AllowRecent)
	_ = json.NewEncoder(w).Encode(out)
}

func (r *Resolver) resolve(ctx context.Context, request sandbox.Resolution) (sandbox.Resolved, error) {
	socket := r.conf.RelaySocket
	if request.AllowRecent && r.conf.RelayExceptionSocket != "" {
		socket = r.conf.RelayExceptionSocket
	} else {
		request.AllowRecent = false // pas d'accord local : le délai s'applique
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return sandbox.Resolved{}, err
	}
	dir, err := r.room(raw)
	if dir != "" {
		defer os.RemoveAll(dir)
	}
	if err != nil {
		return sandbox.Resolved{}, err
	}
	var out bytes.Buffer
	err = r.runner.run(ctx, r.command(request.Ecosystem, []mount{{source: dir, target: "/input"}}, socket, "resolve"), &out)
	switch {
	case errors.Is(err, errTimeout), errors.Is(err, errOutput):
		return sandbox.Resolved{State: sandbox.Unresolvable}, nil
	case err != nil:
		return sandbox.Resolved{}, err
	}
	var answer sandbox.Resolved
	dec := json.NewDecoder(&out)
	dec.DisallowUnknownFields()
	if dec.Decode(&answer) != nil || (answer.State == sandbox.Solved) != (len(answer.Lock) > 0) || len(answer.Lock) > sandbox.MaxDependencyFile {
		return sandbox.Resolved{}, errors.New("réponse de la sandbox illisible")
	}
	if !knownStates[answer.State] {
		return sandbox.Resolved{}, errors.New("état inconnu rendu par la sandbox")
	}
	return answer, nil
}

func (r *Resolver) Serve(ctx context.Context) error {
	listener, err := listen(r.conf.Socket, r.conf.AgentUID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		select {
		case <-r.broken:
			cancel(errLeak)
		case <-ctx.Done():
		}
	}()
	server := &http.Server{Handler: r, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx }, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	r.slot <- struct{}{} // la résolution annulée est terminée
	if err := r.runner.clean(); err != nil {
		return err
	}
	if cause := context.Cause(ctx); errors.Is(cause, errLeak) {
		return cause
	}
	return nil
}

// checkProbe applique les règles des scanners, plus les deux montages propres à la résolution.
func checkProbe(raw []byte, extra ...string) error {
	var p Probe
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	kernel, err := os.ReadFile("/proc/version")
	if err != nil {
		return err
	}
	return p.Check(strings.TrimSpace(string(kernel)), extra...)
}
