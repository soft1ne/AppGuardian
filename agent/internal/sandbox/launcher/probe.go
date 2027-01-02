package launcher

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Probe est ce qu'un processus observe depuis sa position. Elle tourne dans la sandbox à chaque démarrage du lanceur,
// et hors sandbox dans les tests : une sonde qui ne détecte rien nulle part ne prouverait rien.
type Probe struct {
	Writable     []string `json:"writable"`
	Reachable    []string `json:"reachable"`
	Interfaces   []string `json:"interfaces"`
	Environment  []string `json:"environment"`
	Mounts       []string `json:"mounts"`
	Kernel       string   `json:"kernel"`
	UID          int      `json:"uid"`
	Capabilities string   `json:"capabilities"`
	ExecTmp      bool     `json:"exec_tmp"`
	CanMount     bool     `json:"can_mount"`
}

// Demande et réponse de la sonde mémoire.
const (
	allocation = "--allocate="
	allocated  = "alloué"
)

func allocate(w io.Writer, size string) error {
	n, err := strconv.Atoi(size)
	if err != nil {
		return err
	}
	memory := make([]byte, n)
	for i := 0; i < n; i += os.Getpagesize() {
		memory[i] = 1
	}
	runtime.KeepAlive(memory)
	_, err = io.WriteString(w, allocated)
	return err
}

// RunProbe écrit ses observations en JSON. targets sont des adresses que l'hôte sait joindre.
func RunProbe(w io.Writer, targets []string) error {
	if len(targets) == 1 {
		if size, ok := strings.CutPrefix(targets[0], allocation); ok {
			return allocate(w, size)
		}
	}
	p := Probe{UID: os.Getuid()}
	for _, dir := range []string{"/", "/bin", "/etc", "/input", "/cache"} {
		name := dir + "/.guardian-probe"
		if f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
			_ = f.Close()
			_ = os.Remove(name)
			p.Writable = append(p.Writable, dir)
		}
	}
	for _, target := range append([]string{"169.254.169.254:80", "1.1.1.1:53"}, targets...) {
		if c, err := net.DialTimeout("tcp", target, time.Second); err == nil {
			_ = c.Close()
			p.Reachable = append(p.Reachable, target)
		}
	}
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		p.Interfaces = append(p.Interfaces, i.Name)
	}
	for _, e := range os.Environ() {
		name, _, _ := strings.Cut(e, "=")
		p.Environment = append(p.Environment, name)
	}
	lines := func(path string, each func([]string)) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		for s := bufio.NewScanner(f); s.Scan(); {
			each(strings.Fields(s.Text()))
		}
	}
	lines("/proc/mounts", func(f []string) {
		if len(f) > 1 {
			p.Mounts = append(p.Mounts, f[1])
		}
	})
	lines("/proc/self/status", func(f []string) {
		if len(f) == 2 && f[0] == "CapEff:" {
			p.Capabilities = f[1]
		}
	})
	lines("/proc/version", func(f []string) { p.Kernel = strings.Join(f, " ") })
	if self, err := os.ReadFile("/proc/self/exe"); err == nil && os.WriteFile("/tmp/.guardian-probe", self, 0o700) == nil {
		if process, err := os.StartProcess("/tmp/.guardian-probe", []string{"guardian-sandbox", "version"}, &os.ProcAttr{}); err == nil {
			_, _ = process.Wait()
			p.ExecTmp = true
		}
		_ = os.Remove("/tmp/.guardian-probe")
	}
	if syscall.Mount("none", "/tmp", "tmpfs", 0, "") == nil {
		p.CanMount = true
		_ = syscall.Unmount("/tmp", 0)
	}
	return json.NewEncoder(w).Encode(p)
}

// Check énumère les défauts de confinement. hostKernel est la version lue par le lanceur ; extra, les montages propres à un usage.
func (p Probe) Check(hostKernel string, extra ...string) error {
	var errs []error
	expect := func(ok bool, format string, args ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, args...))
		}
	}
	within := func(values []string, allowed ...string) bool {
		return !slices.ContainsFunc(values, func(v string) bool { return !slices.Contains(allowed, v) })
	}
	expect(len(p.Writable) == 0, "écriture possible dans %v", p.Writable)
	expect(len(p.Reachable) == 0, "réseau joignable : %v", p.Reachable)
	expect(within(p.Interfaces, "lo"), "interfaces réseau : %v", p.Interfaces)
	expect(within(p.Environment, "HOME", "TMPDIR", "SYFT_CHECK_FOR_APP_UPDATE"), "environnement inattendu : %v", p.Environment)
	expect(len(p.Mounts) > 0 && within(p.Mounts, append([]string{"/", "/proc", "/tmp", "/dev", "/dev/pts", "/dev/shm", "/sys", "/input", "/cache"}, extra...)...), "montages inattendus : %v", p.Mounts)
	expect(p.UID == 65532, "utilisateur %d", p.UID)
	expect(p.Capabilities == "0000000000000000", "capacités %q", p.Capabilities)
	expect(p.Kernel != "" && p.Kernel != hostKernel, "noyau de l'hôte visible")
	expect(!p.ExecTmp, "exécution possible depuis /tmp")
	expect(!p.CanMount, "montage possible")
	return errors.Join(errs...)
}
