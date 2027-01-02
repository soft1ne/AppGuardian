package launcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// mount est une source de l'hôte montée en lecture seule. Il n'existe pas de variante inscriptible.
type mount struct {
	source, target string
	exec           bool // réservé au programme du lanceur lui-même
}

// command est construite uniquement par ce paquet, jamais à partir d'une demande.
type command struct {
	rootfs string
	argv   []string
	mounts []mount
	limit  int64
}

var (
	errTimeout = errors.New("délai dépassé")
	errOutput  = errors.New("sortie trop volumineuse")
	errExit    = errors.New("code de sortie non nul")
	errLeak    = errors.New("sandbox impossible à détruire")
)

type runner struct {
	runsc   string
	state   string // états runsc et bundles, 0700
	memory  int64
	timeout time.Duration
	// relay autorise la sandbox à joindre les sockets Unix montés, et rien d'autre. Faux pour les scanners.
	relay bool
}

var scannerEnvironment = []string{"HOME=/tmp", "TMPDIR=/tmp", "SYFT_CHECK_FOR_APP_UPDATE=false"}

// base : sans directfs, le processus qui exécute la sandbox tourne en « nobody », sans capacité. Avec directfs (défaut de gVisor),
// il garderait l'UID 0 de l'hôte ; une évasion y serait directement root.
func (r runner) base(args ...string) []string {
	sockets := "--host-uds=none"
	if r.relay {
		sockets = "--host-uds=open"
	}
	return append([]string{"--root", filepath.Join(r.state, "runsc"), "--platform=systrap", "--network=none", "--overlay2=none", "--directfs=false", sockets}, args...)
}

// clean détruit ce qu'un arrêt brutal aurait laissé.
func (r runner) clean() error {
	if out, err := r.output("list", "--quiet"); err == nil {
		for id := range strings.FieldsSeq(out) {
			_, _ = r.output("delete", "--force", id)
		}
	}
	// runsc laisse un espace réseau vide monté ici ; sans démontage, la suppression échouerait.
	_ = unix.Unmount(filepath.Join(r.state, "runsc", "null-netns"), unix.MNT_DETACH)
	if err := os.RemoveAll(r.state); err != nil {
		return err
	}
	return os.MkdirAll(filepath.Join(r.state, "runsc"), 0o700)
}

func (r runner) output(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, r.runsc, r.base(args...)...)
	c.Env = []string{}
	out, err := c.Output()
	return string(out), err
}

// run exécute la commande dans une sandbox neuve et copie sa sortie standard dans out.
func (r runner) run(ctx context.Context, c command, out io.Writer) (err error) {
	var random [16]byte
	_, _ = rand.Read(random[:])
	id := "guardian-" + hex.EncodeToString(random[:])
	bundle := filepath.Join(r.state, id)
	if err := os.Mkdir(bundle, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(bundle)
	spec, err := json.Marshal(r.spec(id, c))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), spec, 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeoutCause(ctx, r.timeout, errTimeout)
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)

	cmd := exec.CommandContext(ctx, r.runsc, r.base("run", "--bundle", bundle, id)...)
	cmd.Env = []string{} // rien de l'environnement du lanceur ne traverse
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdout, cmd.Stderr = &limited{out: out, left: c.limit, full: func() { stop(errOutput) }}, io.Discard // stderr peut citer le contenu du dépôt
	// Le processus sandbox survit à runsc run : il est toujours détruit explicitement, et sa disparition est vérifiée.
	defer func() {
		_, _ = r.output("delete", "--force", id)
		if left, listed := r.output("list", "--quiet"); listed != nil || strings.Contains(left, id) {
			err = errLeak
		}
	}()
	err = cmd.Run()
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if err != nil {
		return errExit
	}
	return nil
}

// limited coupe une sortie au-delà du plafond ; rien n'est tronqué en silence.
type limited struct {
	out  io.Writer
	left int64
	full func()
}

func (l *limited) Write(p []byte) (int, error) {
	if l.left -= int64(len(p)); l.left < 0 {
		l.full()
		return 0, errOutput
	}
	return l.out.Write(p)
}

type object = map[string]any

func (r runner) spec(id string, c command) object {
	mounts := []object{
		{"destination": "/proc", "type": "proc", "source": "proc", "options": []string{"nosuid", "noexec", "nodev", "ro"}},
		{"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "noexec", "nodev", "mode=1777", "size=268435456"}},
	}
	for _, m := range c.mounts {
		options := []string{"bind", "ro", "nosuid", "nodev", "noexec"}
		if m.exec {
			options = options[:4]
		}
		mounts = append(mounts, object{"destination": m.target, "type": "bind", "source": m.source, "options": options})
	}
	none := []string{}
	return object{
		"ociVersion": "1.0.2",
		"hostname":   "sandbox",
		"process": object{
			"user": object{"uid": 65532, "gid": 65532}, "args": c.argv, "cwd": "/",
			"env":             scannerEnvironment,
			"noNewPrivileges": true,
			"capabilities":    object{"bounding": none, "effective": none, "permitted": none, "inheritable": none, "ambient": none},
			"rlimits":         []object{{"type": "RLIMIT_NOFILE", "hard": 4096, "soft": 4096}, {"type": "RLIMIT_CORE", "hard": 0, "soft": 0}},
		},
		"root":   object{"path": c.rootfs, "readonly": true},
		"mounts": mounts,
		"linux": object{
			"cgroupsPath": "/guardian-sandbox/" + id,
			"namespaces":  []object{{"type": "pid"}, {"type": "network"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"}},
			"resources": object{
				"memory": object{"limit": r.memory, "swap": r.memory},
				"cpu":    object{"period": 100000, "quota": 200000},
				"pids":   object{"limit": 512},
			},
		},
	}
}
