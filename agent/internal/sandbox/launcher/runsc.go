package launcher

import (
	"bytes"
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
type mount struct{ source, target string }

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
)

type runner struct {
	runsc   string
	state   string // états runsc et bundles, 0700
	memory  int64
	timeout time.Duration
}

func (r runner) base(args ...string) []string {
	return append([]string{"--root", filepath.Join(r.state, "runsc"), "--platform=systrap", "--network=none", "--overlay2=none", "--host-uds=none"}, args...)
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

// run exécute la commande dans une sandbox neuve et rend sa sortie standard.
func (r runner) run(ctx context.Context, c command) ([]byte, error) {
	var random [16]byte
	_, _ = rand.Read(random[:])
	id := "guardian-" + hex.EncodeToString(random[:])
	bundle := filepath.Join(r.state, id)
	if err := os.Mkdir(bundle, 0o700); err != nil {
		return nil, err
	}
	defer os.RemoveAll(bundle)
	spec, err := json.Marshal(r.spec(id, c))
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), spec, 0o600); err != nil {
		return nil, err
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
	out := &limited{max: c.limit, full: func() { stop(errOutput) }}
	cmd.Stdout, cmd.Stderr = out, io.Discard // stderr peut citer le contenu du dépôt
	// Le processus sandbox survit à runsc run : il est toujours détruit explicitement.
	defer func() { _, _ = r.output("delete", "--force", id) }()
	err = cmd.Run()
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	if err != nil {
		return nil, errExit
	}
	return out.buffer.Bytes(), nil
}

// limited n'embarque pas bytes.Buffer : io.Copy utiliserait son ReadFrom et ignorerait la limite.
type limited struct {
	buffer bytes.Buffer
	max    int64
	full   func()
}

func (l *limited) Write(p []byte) (int, error) {
	if int64(l.buffer.Len()+len(p)) > l.max {
		l.full()
		return 0, errOutput
	}
	return l.buffer.Write(p)
}

type object = map[string]any

func (r runner) spec(id string, c command) object {
	mounts := []object{
		{"destination": "/proc", "type": "proc", "source": "proc", "options": []string{"nosuid", "noexec", "nodev", "ro"}},
		{"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "noexec", "nodev", "mode=1777", "size=268435456"}},
	}
	for _, m := range c.mounts {
		mounts = append(mounts, object{"destination": m.target, "type": "bind", "source": m.source, "options": []string{"bind", "ro", "nosuid", "nodev", "noexec"}})
	}
	none := []string{}
	return object{
		"ociVersion": "1.0.2",
		"hostname":   "sandbox",
		"process": object{
			"user": object{"uid": 65532, "gid": 65532}, "args": c.argv, "cwd": "/",
			"env":             []string{"HOME=/tmp", "TMPDIR=/tmp", "SYFT_CHECK_FOR_APP_UPDATE=false"},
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
