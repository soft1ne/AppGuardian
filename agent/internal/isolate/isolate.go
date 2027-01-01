// Package isolate fait traiter les données d'un dépôt par un processus jetable, à mémoire, temps et fichiers bornés (ADR-027).
// Le programme est toujours ce même binaire et le rôle est connu à la compilation : rien ne vient d'une mission.
// Une entrée hostile ne peut donc arrêter que sa propre mission, jamais l'agent ni les missions voisines.
package isolate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/soft1ne/appguardian/agent/internal/policy"
)

// Argument désigne un processus interne. Le lancer à la main échoue : il attend sa demande sur un descripteur hérité.
const Argument = "internal-child"

const (
	maxReport = 4 << 20
	maxStderr = 64 << 10
)

type Limits struct {
	Memory     int64 `json:"memory"`      // octets de données privées
	FileBytes  int64 `json:"file_bytes"`  // taille maximale d'un fichier écrit
	CPUSeconds int64 `json:"cpu_seconds"` // temps processeur
}

// Role traite une demande. Son erreur est transmise au parent si elle est classée, sinon remplacée par un texte neutre.
type Role func(ctx context.Context, request json.RawMessage, in io.Reader, out io.Writer) (report any, err error)

type envelope struct {
	Role    string          `json:"role"`
	Limits  Limits          `json:"limits"`
	Request json.RawMessage `json:"request"`
}

type answer struct {
	Error  *policy.Error   `json:"error"`
	Report json.RawMessage `json:"report"`
}

func exceeded() error {
	return &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "traitement arrêté : mémoire, temps ou taille de fichier au-delà des limites"}
}

// Main doit être la première instruction du programme. Elle ne rend la main que dans le processus principal.
func Main(roles map[string]Role) {
	if len(os.Args) != 2 || os.Args[1] != Argument {
		return
	}
	if err := child(roles); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func child(roles map[string]Role) error {
	control, report := os.NewFile(3, "demande"), os.NewFile(4, "rapport")
	if control == nil || report == nil {
		return errors.New("processus interne : demande absente")
	}
	var e envelope
	if err := json.NewDecoder(io.LimitReader(control, maxReport)).Decode(&e); err != nil {
		return errors.New("demande illisible")
	}
	_ = control.Close()
	role := roles[e.Role]
	if role == nil {
		return errors.New("rôle inconnu")
	}
	if err := confine(e.Limits); err != nil {
		return err
	}
	out, err := role(context.Background(), e.Request, os.Stdin, os.Stdout)
	var a answer
	switch {
	case err == nil:
		if a.Report, err = json.Marshal(out); err != nil {
			return errors.New("rapport impossible")
		}
	case errors.As(err, &a.Error):
	case errors.Is(err, unix.EFBIG), errors.Is(err, unix.ENOSPC):
		errors.As(exceeded(), &a.Error)
	default:
		a.Error = &policy.Error{Code: "INVALID_INPUT", Detail: "erreur interne du traitement"}
	}
	return json.NewEncoder(report).Encode(a)
}

// confine applique les limites à ce processus, avant de lire la moindre donnée hostile.
func confine(l Limits) error {
	if l.Memory <= 0 || l.FileBytes <= 0 || l.CPUSeconds <= 0 {
		return errors.New("limites obligatoires")
	}
	debug.SetMemoryLimit(l.Memory / 4 * 3) // le ramasse-miettes travaille avant que le noyau ne refuse
	for resource, n := range map[int]int64{unix.RLIMIT_DATA: l.Memory, unix.RLIMIT_FSIZE: l.FileBytes, unix.RLIMIT_CPU: l.CPUSeconds, unix.RLIMIT_NOFILE: 256, unix.RLIMIT_CORE: 0} {
		if err := unix.Setrlimit(resource, &unix.Rlimit{Cur: uint64(n), Max: uint64(n)}); err != nil {
			return fmt.Errorf("limite %d : %w", resource, err)
		}
	}
	// Si le conteneur manque de mémoire, c'est ce processus que le noyau arrête, pas l'agent.
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0o600)
	return unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
}

// Run exécute un rôle. request passe par un tube : ni argument ni variable d'environnement ne porte un jeton.
// Le rapport n'est rempli que si le processus s'est terminé normalement.
func Run(ctx context.Context, role string, limits Limits, request any, in io.Reader, out io.Writer, report any) error {
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	demand, err := json.Marshal(envelope{role, limits, raw})
	if err != nil {
		return err
	}
	controlR, controlW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer controlR.Close()
	defer controlW.Close()
	reportR, reportW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer reportR.Close()
	defer reportW.Close()

	cmd := exec.CommandContext(ctx, "/proc/self/exe", Argument)
	cmd.Env = []string{"GOTRACEBACK=none", "GOMAXPROCS=2"}
	cmd.Stdin, cmd.Stdout = in, out
	stderr := &tail{}
	cmd.Stderr = stderr // sert à reconnaître un manque de mémoire ; jamais journalisé
	cmd.ExtraFiles = []*os.File{controlR, reportW}
	// Pdeathsig suit le fil d'exécution qui a créé le processus : il doit vivre aussi longtemps que lui.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Start(); err != nil {
		return &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "processus de traitement impossible à créer", Retryable: true}
	}
	_ = controlR.Close()
	_ = reportW.Close()
	go func() {
		_, _ = controlW.Write(demand)
		_ = controlW.Close()
	}()
	received := make(chan []byte, 1)
	go func() {
		raw, _ := io.ReadAll(io.LimitReader(reportR, maxReport+1))
		received <- raw
		_, _ = io.Copy(io.Discard, reportR)
	}()
	waited := cmd.Wait()
	got := <-received
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if !cmd.ProcessState.Success() {
		status, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if status.Signaled() || stderr.contains("out of memory", "cannot allocate memory") || stderr.runtimeCrash() {
			return exceeded()
		}
		return &policy.Error{Code: "INVALID_INPUT", Detail: "erreur interne du traitement"}
	}
	var a answer
	if len(got) > maxReport || json.Unmarshal(got, &a) != nil {
		return &policy.Error{Code: "INVALID_INPUT", Detail: "rapport de traitement illisible"}
	}
	if a.Error != nil {
		if len(a.Error.Code) > 64 || len(a.Error.Detail) > 300 || strings.ContainsFunc(a.Error.Detail, unicode.IsControl) {
			return &policy.Error{Code: "INVALID_INPUT", Detail: "erreur interne du traitement"}
		}
		return a.Error
	}
	if waited != nil { // copie d'entrée ou de sortie interrompue
		return &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "échange interrompu avec le processus de traitement", Retryable: true}
	}
	return json.Unmarshal(a.Report, report)
}

// tail garde le début de la sortie d'erreur ; le reste est lu puis oublié.
type tail struct{ b bytes.Buffer }

func (t *tail) Write(p []byte) (int, error) {
	if room := maxStderr - t.b.Len(); room > 0 {
		t.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (t *tail) contains(any ...string) bool {
	for _, s := range any {
		if bytes.Contains(t.b.Bytes(), []byte(s)) {
			return true
		}
	}
	return false
}

// runtimeCrash reconnaît un plantage du moteur d'exécution lui-même : sans mémoire, le ramasse-miettes de Go 1.27 peut lire une adresse
// nulle au lieu d'annoncer « out of memory ». Une erreur de notre code commence, elle, par « panic: ».
func (t *tail) runtimeCrash() bool {
	return bytes.HasPrefix(t.b.Bytes(), []byte("SIGSEGV: segmentation violation\nPC=")) && t.contains("\ngoroutine 0 ")
}
