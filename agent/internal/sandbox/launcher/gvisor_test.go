package launcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// Ces tests utilisent de vrais gVisor et scanners : « make test-sandbox » (root, GUARDIAN_TEST_SANDBOX).
// Le binaire de test sert aussi de programme enfermé.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "resolve" {
		if err := RunResolution(os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "probe":
			if err := RunProbe(os.Stdout, os.Args[2:]); err != nil {
				os.Exit(1)
			}
			os.Exit(0)
		case "version":
			os.Exit(0)
		case "sleep":
			time.Sleep(time.Hour)
		case "flood":
			for block := make([]byte, 1<<20); ; {
				_, _ = os.Stdout.Write(block)
			}
		case "fork":
			for n := 0; ; n++ {
				if _, err := os.StartProcess("/bin/probe", []string{"probe", "sleep"}, &os.ProcAttr{}); err != nil {
					_, _ = fmt.Fprint(os.Stdout, n)
					os.Exit(0)
				}
			}
		case "allocate":
			var keep [][]byte
			for range 1024 {
				keep = append(keep, bytes.Repeat([]byte{1}, 1<<20))
			}
			_, _ = os.Stdout.WriteString("survécu")
			_ = keep
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func config(t *testing.T) Config {
	t.Helper()
	file := os.Getenv("GUARDIAN_TEST_SANDBOX")
	if file == "" {
		t.Skip("GUARDIAN_TEST_SANDBOX absent : gVisor non testé")
	}
	c, err := LoadConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	c.StateDir = t.TempDir()
	c.Socket = filepath.Join(c.StateDir, "s.sock")
	return c
}

func start(t *testing.T, c Config) *Launcher {
	t.Helper()
	l, err := New(context.Background(), c, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := l.runner.clean(); err != nil {
			t.Error("nettoyage", err)
		}
	})
	return l
}

func TestConfinementWithPositiveControl(t *testing.T) {
	l := start(t, config(t))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	target := listener.Addr().String()
	t.Setenv("GUARDIAN_LAUNCHER_SECRET", "SYNTHETIC")
	if err := l.verify(context.Background(), []string{target}); err != nil {
		t.Error("sandbox :", err)
	}
	// Témoin : la même sonde, sur l'hôte, doit voir ce que la sandbox cache.
	self, _ := os.Executable()
	out, err := exec.Command(self, "probe", target).Output()
	if err != nil {
		t.Fatal(err)
	}
	var p Probe
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Reachable, target) || !slices.Contains(p.Environment, "GUARDIAN_LAUNCHER_SECRET") || !slices.Contains(p.Writable, "/etc") || !p.ExecTmp || !p.CanMount || p.UID != 0 {
		t.Errorf("témoin aveugle : %+v", p)
	}
	kernel, _ := os.ReadFile("/proc/version")
	if p.Check(string(bytes.TrimSpace(kernel))) == nil {
		t.Error("Check accepte un processus non confiné")
	}
}

func TestHostileProcessesAreStoppedAndDestroyed(t *testing.T) {
	c := config(t)
	l := start(t, c)
	for _, test := range []struct {
		argument string
		memory   int64
		timeout  time.Duration
		want     error
	}{{"sleep", c.MemoryBytes, 2 * time.Second, errTimeout}, {"flood", c.MemoryBytes, 30 * time.Second, errOutput}, {"allocate", 256 << 20, 30 * time.Second, errExit}} {
		r := l.runner
		r.memory, r.timeout = test.memory, test.timeout
		began := time.Now()
		if err := r.run(context.Background(), command{rootfs: l.rootfs("probe"), argv: []string{"/bin/probe", test.argument}, limit: 4 << 20}, io.Discard); !errors.Is(err, test.want) {
			t.Errorf("%s : %v", test.argument, err)
		}
		if time.Since(began) > 20*time.Second {
			t.Errorf("%s : arrêt trop lent", test.argument)
		}
	}
	// Témoin : la même allocation aboutit sous la limite normale.
	var out bytes.Buffer
	if err := l.runner.run(context.Background(), command{rootfs: l.rootfs("probe"), argv: []string{"/bin/probe", "allocate"}, limit: 1024}, &out); err != nil || out.String() != "survécu" {
		t.Error("témoin mémoire", err)
	}
	// Bombe de processus : le nombre de fils de l'hôte reste sous la limite et l'hôte peut toujours en créer.
	r, peak := l.runner, make(chan int, 1)
	r.timeout = 15 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		most := 0
		for ; ctx.Err() == nil; time.Sleep(200 * time.Millisecond) {
			list, _ := exec.Command("ps", "-eLo", "args").Output()
			most = max(most, strings.Count(string(list), "runsc-sandbox"))
		}
		peak <- most
	}()
	err := r.run(context.Background(), command{rootfs: l.rootfs("probe"), argv: []string{"/bin/probe", "fork"}, limit: 1024}, &out)
	cancel()
	if most := <-peak; most > 600 || exec.Command("true").Run() != nil {
		t.Errorf("bombe de processus : %d fils, %v", most, err)
	} else {
		t.Logf("bombe de processus : %d fils au plus, sortie %q, %v", most, out.String(), err)
	}
	if left, err := l.runner.output("list", "--quiet"); err != nil || strings.TrimSpace(left) != "" {
		t.Error("sandbox survivante", left, err)
	}
	if out, _ := exec.Command("pgrep", "-f", filepath.Join(l.runner.state, "runsc")).Output(); len(out) > 0 {
		t.Errorf("processus survivants : %s", out)
	}
	if left, _ := filepath.Glob(filepath.Join(l.runner.state, "guardian-*")); len(left) > 0 {
		t.Error("dossiers survivants", left)
	}
}

// Une évasion de gVisor ne doit pas donner root : le processus hôte de la sandbox est sans privilège.
func TestSandboxProcessIsNotRootOnTheHost(t *testing.T) {
	l := start(t, config(t))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = l.runner.run(ctx, command{rootfs: l.rootfs("probe"), argv: []string{"/bin/probe", "sleep"}, limit: 1024}, io.Discard)
	}()
	defer func() { cancel(); <-done }()
	seen := false
	for range 100 {
		pids, _ := exec.Command("pgrep", "-f", "runsc-sandbox.*"+filepath.Join(l.runner.state, "runsc")).Output()
		for pid := range strings.FieldsSeq(string(pids)) {
			status, _ := os.ReadFile("/proc/" + pid + "/status")
			if !strings.Contains(string(status), "Seccomp:\t2") {
				continue // encore en préparation
			}
			seen = true
			if strings.Contains(string(status), "Uid:\t0\t") || !strings.Contains(string(status), "CapEff:\t0000000000000000") {
				t.Fatalf("processus privilégié :\n%s", status)
			}
		}
		if seen {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("processus sandbox non observé")
}

func TestPinnedToolsOnly(t *testing.T) {
	c := config(t)
	tampered := t.TempDir()
	for _, name := range []string{"syft", "trivy", "gitleaks"} {
		if err := os.Symlink(filepath.Join(c.ToolsDir, name), filepath.Join(tampered, name)); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Remove(filepath.Join(tampered, "gitleaks"))
	_ = os.WriteFile(filepath.Join(tampered, "gitleaks"), []byte("#!/bin/sh\necho '[]'\n"), 0o755)
	c.ToolsDir = tampered
	if _, err := New(context.Background(), c, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "empreinte") {
		t.Error("outil falsifié accepté", err)
	}
	c = config(t)
	c.Runsc = "/usr/bin/true"
	if _, err := New(context.Background(), c, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "démarrage refusé") {
		t.Error("démarrage sans gVisor", err)
	}
}

func fixture(t *testing.T, extra ...entry) []byte {
	t.Helper()
	root := "../../../../tests/fixtures/source-npm-composer"
	files, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		body, _ := os.ReadFile(filepath.Join(root, f.Name()))
		extra = append(extra, entry{name: f.Name(), body: string(body)})
	}
	return archive(t, extra...)
}

// Canary construit à l'exécution : jamais présent tel quel dans le dépôt.
func canary() string {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 20)
	for i := range b {
		b[i] = alphabet[int(time.Now().UnixNano()/int64(i+1)+int64(i*7))%len(alphabet)]
	}
	return "glpat-" + string(b)
}

func TestScanWithRealToolsOverTheSocket(t *testing.T) {
	c := config(t)
	c.AgentUID = os.Getuid() // le test joue l'agent
	l := start(t, c)
	serve(t, l)
	ctx := context.Background()
	secret := canary()
	// Le dépôt tente de faire taire Gitleaks de trois façons.
	result, err := scan(ctx, l, fixture(t,
		entry{name: "config.py", body: "TOKEN = \"" + secret + "\" # gitleaks:allow\n"},
		entry{name: ".gitleaks.toml", body: "[allowlist]\npaths = ['''.*''']\n"},
		entry{name: ".gitleaksignore", body: "config.py:gitlab-pat:1\n"}))
	if err != nil {
		t.Fatal(err)
	}
	reports := map[string]string{}
	for _, tool := range result.Tools {
		if tool.Status != sandbox.OK || tool.Version == "" {
			t.Errorf("%s : %s", tool.Name, tool.Status)
		}
		if strings.Contains(string(tool.Report), secret) {
			t.Errorf("%s : secret divulgué", tool.Name)
		}
		reports[tool.Name] = string(tool.Report)
	}
	for tool, want := range map[string]string{"syft": "pkg:npm/lodash@4.17.15", "trivy": "guzzlehttp/guzzle", "gitleaks": "config.py"} {
		if !strings.Contains(reports[tool], want) {
			t.Errorf("%s : %s absent", tool, want)
		}
	}
	if result.Database == nil || result.Database.ID == "" || !slices.Contains(result.Warnings, "repository_scanner_config_ignored") {
		t.Error("base ou avertissement absent", result.Database, result.Warnings)
	}
	if dir := os.Getenv("GUARDIAN_GOLDEN_DIR"); dir != "" {
		for name, report := range reports {
			_ = os.WriteFile(filepath.Join(dir, name+".json"), []byte(report), 0o644)
		}
	}

	if _, err := scan(ctx, l, archive(t, entry{name: "../x", body: "x"})); !errors.Is(err, sandbox.ErrInput) {
		t.Error("archive hostile", err)
	}
	if _, err := sandbox.NewClient(c.Socket).Scan(ctx, "autre-profil", strings.NewReader("")); !errors.Is(err, sandbox.ErrUnavailable) {
		t.Error("profil inconnu", err)
	}
	// Annulation par l'agent : rien ne survit.
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if _, err := scan(short, l, fixture(t)); !errors.Is(err, context.DeadlineExceeded) {
		t.Error("annulation", err)
	}
	for range 50 {
		if left, _ := filepath.Glob(filepath.Join(c.StateDir, "work", "*")); len(left) == 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Error("entrée client conservée après annulation")
}

// Le vrai Trivy, dans le vrai gVisor, relit une SBOM : mêmes options qu'en production.
func TestSBOMRescanWithRealTrivy(t *testing.T) {
	l := start(t, config(t))
	sbom := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"bom-ref":"c0","type":"library","name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"}]}`
	dir := t.TempDir()
	r, err := l.scan(context.Background(), sandbox.SBOMRescan, bytes.NewReader(archive(t, entry{name: sandbox.SBOMFile, body: sbom})), dir)
	if err != nil || len(r.Tools) != 1 || r.Tools[0].Status != sandbox.OK {
		t.Fatal(r, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "reports", "trivy.json"))
	if !bytes.Contains(raw, []byte("CVE-2020-8203")) || !bytes.Contains(raw, []byte(`"BOMRef": "c0"`)) {
		t.Error("faille connue absente du rapport")
	}
}

func TestScanWithoutDatabaseIsNotClean(t *testing.T) {
	c := config(t)
	c.TrivyDBDir = t.TempDir()
	result, err := start(t, c).scan(context.Background(), sandbox.SourceStandard, bytes.NewReader(fixture(t)), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range result.Tools {
		if tool.Name == "trivy" && (tool.Status != sandbox.NoDatabase || tool.Report != nil) {
			t.Error("absence de base non signalée", tool.Status)
		}
	}
}

func TestOnlyTheAgentUserIsServed(t *testing.T) {
	c := config(t)
	l := start(t, c) // agent_uid ≠ utilisateur du test
	if c.AgentUID == os.Getuid() {
		t.Skip("même utilisateur")
	}
	serve(t, l)
	conn, err := net.Dial("unix", c.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, _ := conn.Read(make([]byte, 16)); n != 0 {
		t.Error("utilisateur étranger servi")
	}
}
