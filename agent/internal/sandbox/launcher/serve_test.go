package launcher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// fake remplace runsc par un script : ces tests portent sur le service, pas sur gVisor. $W est le dossier d'état.
func fake(t *testing.T, script string, change func(*Config)) *Launcher {
	t.Helper()
	dir := t.TempDir()
	runsc := filepath.Join(dir, "runsc")
	if err := os.WriteFile(runsc, []byte("#!/bin/sh\nW="+dir+"\ncase \"$*\" in *' run '*) "+script+";; *' list '*) cat $W/left 2>/dev/null; exit 0;; esac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := Config{Socket: filepath.Join(dir, "s.sock"), AgentUID: os.Getuid(), Runsc: runsc, TrivyDBDir: filepath.Join(dir, "trivy"), StateDir: dir,
		MaxInputBytes: 1 << 20, MaxFiles: 100, ToolTimeout: 20 * time.Second, UploadTimeout: 20 * time.Second, MaxDBAge: time.Hour, Concurrency: 1}
	if change != nil {
		change(&c)
	}
	_ = os.MkdirAll(filepath.Join(dir, "work"), 0o700)
	_ = os.MkdirAll(filepath.Join(dir, "run"), 0o700)
	return &Launcher{conf: c, log: slog.New(slog.NewTextHandler(t.Output(), nil)), slots: make(chan struct{}, c.Concurrency), queue: make(chan struct{}, c.Concurrency+maxWaiting), broken: make(chan struct{}, 1),
		runner: runner{runsc: runsc, state: filepath.Join(dir, "run"), memory: 1 << 30, timeout: c.ToolTimeout}}
}

// serve démarre le service et rend la fonction qui l'arrête.
func serve(t *testing.T, l *Launcher) func() error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Serve(ctx) }()
	for range 200 {
		if _, err := os.Stat(l.conf.Socket); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop := sync.OnceValue(func() error { cancel(); return <-done })
	t.Cleanup(func() { _ = stop() })
	return stop
}

func scan(ctx context.Context, l *Launcher, archive []byte) (sandbox.Result, error) {
	body, err := sandbox.NewClient(l.conf.Socket).Scan(ctx, sandbox.SourceStandard, bytes.NewReader(archive))
	if err != nil {
		return sandbox.Result{}, err
	}
	defer body.Close()
	return sandbox.ReadResult(body, sandbox.SourceStandard)
}

func dial(t *testing.T, l *Launcher, request string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", l.conf.Socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_, _ = io.WriteString(c, request)
	return c
}

const request = "POST /v1/scans/" + sandbox.SourceStandard + " HTTP/1.1\r\nHost: x\r\n"

// Un agent compromis ne peut pas confisquer la place d'analyse en envoyant au compte-gouttes ou en ne lisant jamais.
func TestStalledClientsDoNotHoldTheSlot(t *testing.T) {
	l := fake(t, "head -c 8000000 /dev/zero", func(c *Config) { c.UploadTimeout = 500 * time.Millisecond })
	serve(t, l)
	good := archive(t, entry{name: "a", body: "x"})
	dial(t, l, request+"Transfer-Encoding: chunked\r\n\r\n5\r\nabc")
	time.Sleep(100 * time.Millisecond)
	dial(t, l, request+fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(good), good)) // ne lira jamais la réponse
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := scan(ctx, l, good)
	if err != nil || len(r.Tools) != 3 || len(r.Tools[0].Report) != 8_000_000 {
		t.Fatal("place confisquée", err)
	}
}

func TestConcurrentRequestsAreBounded(t *testing.T) {
	l := fake(t, "sleep 0.1; echo '{}'", nil)
	serve(t, l)
	good := archive(t, entry{name: "a", body: "x"})
	var mu sync.Mutex
	var busy, ok int
	var all sync.WaitGroup
	for range 14 { // une active, huit en attente
		all.Go(func() {
			_, err := scan(context.Background(), l, good)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else if errors.Is(err, sandbox.ErrUnavailable) {
				busy++
			}
		})
	}
	all.Wait()
	if ok < 1+maxWaiting || busy == 0 || ok+busy != 14 {
		t.Errorf("%d servies, %d refusées", ok, busy)
	}
}

func TestConnectionsAreBounded(t *testing.T) {
	l := fake(t, "echo '{}'", nil) // lanceur neuf : aucune analyse qui se ferme ne tient encore une place
	serve(t, l)
	good := archive(t, entry{name: "a", body: "x"})
	var open []net.Conn
	for range 3 * maxConnections {
		open = append(open, dial(t, l, ""))
	}
	var closed atomic.Int32
	var reads sync.WaitGroup
	for _, c := range open {
		reads.Go(func() {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Read(make([]byte, 1)); errors.Is(err, io.EOF) {
				closed.Add(1)
			}
		})
	}
	reads.Wait()
	if closed.Load() != 2*maxConnections {
		t.Errorf("%d connexions fermées sur %d, %d attendues", closed.Load(), len(open), 2*maxConnections)
	}
	for _, c := range open {
		_ = c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := scan(context.Background(), l, good); err != nil {
		t.Error("places non rendues", err)
	}
	if left, _ := filepath.Glob(filepath.Join(l.conf.StateDir, "work", "*")); len(left) != 0 {
		t.Error("entrées conservées", left)
	}
}

func TestNothingButTheKnownProfile(t *testing.T) {
	l := fake(t, "touch $W/executed", nil)
	serve(t, l)
	client := http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", l.conf.Socket) }}}
	defer client.CloseIdleConnections()
	for _, target := range []string{"GET /v1/scans/source-standard-v1", "POST /v1/scans/autre", "POST /v1/scans/source-standard-v1?image=x", "POST /v1/scans/source-standard-v1/../x", "POST /v1/run", "PUT /v1/scans/source-standard-v1", "POST /v1/scans/", "POST /v1/database", "GET /v1/database?x=1", "GET /v1/database/.."} {
		method, path, _ := strings.Cut(target, " ")
		req, _ := http.NewRequest(method, "http://sandbox"+path, strings.NewReader(`{"command":"id","image":"x","mounts":["/"]}`))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Error(target, resp.StatusCode)
		}
	}
	if _, err := scan(context.Background(), l, []byte(`{"command":"id"}`)); !errors.Is(err, sandbox.ErrInput) {
		t.Error("corps JSON accepté", err)
	}
	if _, err := os.Stat(filepath.Join(l.conf.StateDir, "executed")); err == nil {
		t.Error("exécution à partir d'une demande invalide")
	}
}

func TestSBOMProfileAcceptsOneFileOnly(t *testing.T) {
	l := fake(t, `printf '{}'; echo "$*" >> $W/executed`, nil)
	serve(t, l)
	_ = os.MkdirAll(filepath.Join(l.conf.TrivyDBDir, "db"), 0o755)
	client := sandbox.NewClient(l.conf.Socket)
	if d, err := client.Database(context.Background()); d != nil || err != nil {
		t.Error("base annoncée alors qu'il n'y en a pas", d, err)
	}
	updated := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	_ = os.WriteFile(filepath.Join(l.conf.TrivyDBDir, "db", "metadata.json"), []byte(`{"UpdatedAt":"`+updated.Format(time.RFC3339)+`"}`), 0o644)
	if d, err := client.Database(context.Background()); err != nil || d == nil || !d.UpdatedAt.Equal(updated) || d.Stale {
		t.Error(d, err)
	}
	for name, entries := range map[string][]entry{"autre nom": {{name: "x.json", body: "{}"}}, "deux fichiers": {{name: sandbox.SBOMFile, body: "{}"}, {name: "trivy.yaml", body: "x"}}, "dossier": {{name: sandbox.SBOMFile + "/x", body: "{}"}}, "vide": {}} {
		if _, err := client.Scan(context.Background(), sandbox.SBOMRescan, bytes.NewReader(archive(t, entries...))); !errors.Is(err, sandbox.ErrInput) {
			t.Error(name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(l.conf.StateDir, "executed")); err == nil {
		t.Error("outil lancé sur une archive refusée")
	}
	body, err := client.Scan(context.Background(), sandbox.SBOMRescan, bytes.NewReader(archive(t, entry{name: sandbox.SBOMFile, body: "{}"})))
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	r, err := sandbox.ReadResult(body, sandbox.SBOMRescan)
	if err != nil || len(r.Tools) != 1 || r.Tools[0].Name != "trivy" || r.Tools[0].Status != sandbox.OK {
		t.Error(r, err)
	}
}

func TestFailuresOfTheHostAreNotHidden(t *testing.T) {
	good := archive(t, entry{name: "a", body: "x"})
	t.Run("sandbox indestructible", func(t *testing.T) {
		l := fake(t, "for id; do :; done; echo $id > $W/left; echo '{}'", nil)
		stop := serve(t, l)
		if _, err := scan(context.Background(), l, good); err == nil {
			t.Error("résultat rendu")
		}
		time.Sleep(200 * time.Millisecond)
		if err := stop(); !errors.Is(err, errLeak) {
			t.Error("le service a continué", err)
		}
	})
	t.Run("disque insuffisant", func(t *testing.T) {
		l := fake(t, "touch $W/executed", func(c *Config) { c.MaxInputBytes = 1 << 60 })
		serve(t, l)
		if _, err := scan(context.Background(), l, good); !errors.Is(err, sandbox.ErrUnavailable) {
			t.Error(err)
		}
	})
	t.Run("base remplacée pendant l'analyse", func(t *testing.T) {
		now := time.Now().UTC()
		meta := func(age time.Duration) string { return `{"UpdatedAt":"` + now.Add(-age).Format(time.RFC3339) + `"}` }
		l := fake(t, "case \"$(cat $W/run/*/config.json)\" in *bin/trivy*) cp $W/next $W/trivy/db/metadata.json;; esac; echo '{}'", nil)
		_ = os.MkdirAll(filepath.Join(l.conf.TrivyDBDir, "db"), 0o755)
		current := filepath.Join(l.conf.TrivyDBDir, "db", "metadata.json")
		_ = os.WriteFile(current, []byte(meta(time.Minute)), 0o644)
		_ = os.WriteFile(filepath.Join(l.conf.StateDir, "next"), []byte(meta(time.Minute)), 0o644)
		serve(t, l)
		if r, err := scan(context.Background(), l, good); err != nil || r.Tools[1].Status != sandbox.OK { // témoin
			t.Fatal(r, err)
		}
		_ = os.WriteFile(filepath.Join(l.conf.StateDir, "next"), []byte(meta(time.Second)), 0o644)
		if r, err := scan(context.Background(), l, good); err != nil || r.Tools[1].Status != sandbox.Failed {
			t.Error("identifiant de base faux", r, err)
		}
	})
	t.Run("limite mémoire inopérante", func(t *testing.T) {
		if err := fake(t, "printf '"+allocated+"'", nil).verifyMemory(context.Background()); err == nil {
			t.Error("démarrage accepté")
		}
	})
}

func TestSocketNeverFollowsALink(t *testing.T) {
	dir := t.TempDir()
	victim, path := filepath.Join(dir, "victime"), filepath.Join(dir, "s.sock")
	_ = os.WriteFile(victim, []byte("intact"), 0o644)
	_ = os.Symlink(victim, path)
	if _, err := listen(path, os.Getuid()); err == nil {
		t.Error("lien accepté")
	}
	_ = os.Remove(path)
	_ = os.WriteFile(path, nil, 0o644)
	if _, err := listen(path, os.Getuid()); err == nil {
		t.Error("fichier ordinaire remplacé")
	}
	_ = os.Remove(path)
	for range 2 { // un socket laissé par un arrêt brutal est repris
		listener, err := listen(path, os.Getuid())
		if err != nil {
			t.Fatal(err)
		}
		if info, _ := os.Lstat(path); info.Mode().Perm() != 0o600 {
			t.Error("droits du socket", info.Mode())
		}
		listener.(*peers).Listener.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = listener.Close()
	}
	if raw, _ := os.ReadFile(victim); string(raw) != "intact" {
		t.Error("cible altérée")
	}
}

func TestTrustedPaths(t *testing.T) {
	if err := trusted("/etc/passwd"); err != nil {
		t.Error("témoin", err)
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "outil")
	_ = os.WriteFile(tool, nil, 0o755)
	if os.Getuid() != 0 {
		if trusted(tool) == nil {
			t.Error("fichier d'un autre compte accepté")
		}
		t.Skip("suite réservée à root")
	}
	for name, c := range map[string]struct {
		change func()
		ok     bool
	}{
		"témoin":                   {func() {}, true},
		"fichier modifiable":       {func() { _ = os.Chmod(tool, 0o775) }, false},
		"fichier de l'agent":       {func() { _ = os.Chown(tool, 10001, 0) }, false},
		"dossier modifiable":       {func() { _ = os.Chmod(dir, 0o777) }, false},
		"dossier de l'agent":       {func() { _ = os.Chown(dir, 10001, 0) }, false},
		"lien vers une cible sûre": {func() { _ = os.Remove(tool); _ = os.Symlink("/bin/sh", tool) }, true},
		"lien de l'agent":          {func() { _ = os.Remove(tool); _ = os.Symlink("/bin/sh", tool); _ = os.Lchown(tool, 10001, 0) }, false},
	} {
		_ = os.Remove(tool)
		_ = os.WriteFile(tool, nil, 0o755)
		_ = os.Chown(dir, 0, 0)
		_ = os.Chmod(dir, 0o755)
		c.change()
		if err := trusted(tool); (err == nil) != c.ok {
			t.Errorf("%s : %v", name, err)
		}
	}
	_ = os.Chown(dir, 0, 0)
	_ = os.Chmod(dir, 0o755)
}

func TestImplicitFoldersAreCounted(t *testing.T) {
	deep := make([]entry, 3)
	for i := range deep {
		deep[i] = entry{name: strings.Repeat(string(rune('a'+i))+"/", 40) + "f"}
	}
	if _, err := extract(context.Background(), bytes.NewReader(archive(t, deep...)), t.TempDir(), Limits{Bytes: 1000, Files: 100}); !errors.Is(err, ErrArchive) {
		t.Error("inodes illimités", err)
	}
	if _, err := extract(context.Background(), bytes.NewReader(archive(t, deep[0], entry{name: "a/b"}, entry{name: "a/a/g"})), t.TempDir(), Limits{Bytes: 1000, Files: 43}); err != nil {
		t.Error("dossier compté deux fois", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := extract(ctx, bytes.NewReader(archive(t, deep[0])), t.TempDir(), Limits{Bytes: 1000, Files: 100}); !slices.Contains([]error{context.Canceled}, err) {
		t.Error("annulation ignorée", err)
	}
}
