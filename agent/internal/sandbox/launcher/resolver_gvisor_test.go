package launcher

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/deps"
	"github.com/soft1ne/appguardian/agent/internal/relay"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// Vrais gVisor, npm, Composer et registres publics. Lancé par scripts/test-resolver.sh.
func TestRealResolution(t *testing.T) {
	file := os.Getenv("GUARDIAN_TEST_RESOLVER")
	if file == "" {
		t.Skip("GUARDIAN_TEST_RESOLVER absent")
	}
	conf, err := LoadResolverConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	rc := relay.Defaults()
	up, err := relay.New(rc, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for socket, waivers := range map[string]bool{conf.RelaySocket: false, conf.RelayExceptionSocket: true} {
		_ = os.Remove(socket)
		l, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(socket, 0o666)
		s := &http.Server{Handler: up.Handler(waivers)}
		go func() { _ = s.Serve(l) }()
		t.Cleanup(func() { _ = s.Close() })
	}
	r, err := NewResolver(t.Context(), conf, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.runner.clean() })
	pair := func(eco, dir string) deps.Pair {
		m, l := deps.Files(eco)
		read := func(f string) []byte {
			raw, err := os.ReadFile(filepath.Join("../../../../tests/fixtures/correction-npm-composer", dir, f))
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		return deps.Pair{Manifest: read(m), Lock: read(l)}
	}
	solve := func(eco, name, version string, before deps.Pair) (deps.Report, sandbox.Resolved, time.Duration) {
		t.Helper()
		start := time.Now()
		tree, err := deps.Read(eco, before, deps.PublicRegistries)
		if err != nil {
			t.Fatal(err)
		}
		manifest, direct, err := deps.Edit(eco, before.Manifest, name, version)
		if err != nil {
			t.Fatal(err)
		}
		q := sandbox.Resolution{Ecosystem: eco, Package: name, Version: version, Direct: direct, Manifest: manifest, Lock: before.Lock}
		if eco == "composer" {
			if q.PHP, err = deps.PHPVersion(before.Manifest); err != nil {
				t.Fatal(err)
			}
		}
		out, err := r.resolve(t.Context(), q)
		if err != nil {
			t.Fatal(name, err)
		}
		if out.State != sandbox.Solved {
			return deps.Report{}, out, time.Since(start)
		}
		report, err := deps.Check(eco, name, tree.Holding(name), version, before, deps.Pair{Manifest: manifest, Lock: out.Lock}, deps.PublicRegistries)
		if err != nil {
			t.Fatal(name, err)
		}
		return report, out, time.Since(start)
	}
	front, api := pair("npm", "front"), pair("composer", "api")
	for _, x := range []struct {
		eco, name, version string
		pair               deps.Pair
		from               string
	}{{"npm", "lodash", "4.17.21", front, "4.17.20"}, {"composer", "twig/twig", "3.3.8", api, "3.3.7"}, {"composer", "guzzlehttp/psr7", "2.4.5", api, "2.4.3"}} {
		got, out, took := solve(x.eco, x.name, x.version, x.pair)
		if out.State != sandbox.Solved || len(got.Violations) > 0 || !got.Reached || !slices.Equal(got.Changes.Changed, []deps.Move{{Name: x.name, From: x.from, To: x.version}}) {
			t.Errorf("%s : %s %+v", x.name, out.State, got)
		}
		t.Logf("%s %s → %s en %s : %+v", x.name, x.from, x.version, took.Round(100*time.Millisecond), got.Changes)
	}
	// Un parent exige une version exacte : npm n'y peut rien, le contrôle le voit.
	if got, out, _ := solve("npm", "minimist", "1.2.8", front); out.State == sandbox.Solved && got.Reached || deps.Parents("npm", front.Lock, "minimist") != "mkdirp@0.5.1" {
		t.Error("parent bloquant non vu", out.State, got)
	}
	if _, out, _ := solve("npm", "lodash", "4.99.0", front); out.State != relay.Absent {
		t.Error("version inexistante :", out.State)
	}
	// Dépôt hostile : ses scripts sont présents, aucun n'est lancé, et aucun fichier n'apparaît sur l'hôte.
	if _, err := os.Stat("/tmp/CLIENT_CODE_EXECUTED"); err == nil {
		t.Error("code client exécuté")
	}
	if left, _ := os.ReadDir(filepath.Join(conf.StateDir, "work")); len(left) > 0 {
		t.Error("dossiers restants")
	}
	// Annulation dès que la sandbox est vue en marche : elle disparaît, quelle que soit la vitesse de la machine.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	seen := make(chan bool, 1)
	go func() {
		defer cancel()
		for range 1000 {
			if out, _ := r.runner.output("list", "--quiet"); strings.TrimSpace(out) != "" {
				seen <- true
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		seen <- false
	}()
	if _, err := r.resolve(ctx, sandbox.Resolution{Ecosystem: "npm", Package: "lodash", Version: "4.17.21", Direct: true, Manifest: front.Manifest, Lock: front.Lock}); err == nil {
		t.Error("annulation ignorée")
	}
	if !<-seen {
		t.Error("sandbox jamais vue : l'annulation ne prouve rien")
	}
	if out, _ := r.runner.output("list", "--quiet"); strings.TrimSpace(out) != "" {
		t.Error("sandbox restante", out)
	}
	t.Run("sonde avec témoins", func(t *testing.T) {
		// Le relais est joignable depuis la sandbox ; un autre socket de l'hôte, non monté, ne l'est pas ; le réseau non plus.
		var out bytes.Buffer
		if err := r.runner.run(t.Context(), r.command("npm", nil, conf.RelaySocket, "probe"), &out); err != nil {
			t.Fatal(err)
		}
		if err := checkProbe(out.Bytes(), "/guardian", insideRelay); err != nil {
			t.Error(err)
		}
		if err := checkProbe(out.Bytes()); err == nil {
			t.Error("la sonde ne voit pas le montage du relais : elle ne prouve rien")
		}
		_, _ = io.Copy(io.Discard, &out)
	})
}
