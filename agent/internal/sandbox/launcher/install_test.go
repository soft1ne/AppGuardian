package launcher

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/bundle"
)

type installation struct {
	c            Config
	dir, keys    string
	key, unknown ed25519.PrivateKey
}

func newInstallation(t *testing.T) installation {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("root requis : l'installeur refuse un dossier d'un autre compte")
	}
	dir := t.TempDir()
	public, key, _ := ed25519.GenerateKey(nil)
	_, unknown, _ := ed25519.GenerateKey(nil)
	raw, _ := json.Marshal(map[string]string{"synthetic": base64.StdEncoding.EncodeToString(public)})
	_ = os.WriteFile(filepath.Join(dir, "keys.json"), raw, 0o600)
	_ = os.Mkdir(filepath.Join(dir, "trivy"), 0o755)
	return installation{Config{TrivyDBDir: filepath.Join(dir, "trivy"), MaxDBAge: 24 * time.Hour}, dir, filepath.Join(dir, "keys.json"), key, unknown}
}

func manifest(sequence int64) bundle.Manifest {
	now := time.Now().UTC().Truncate(time.Second)
	return bundle.Manifest{SchemaVersion: 1, BundleID: "synthetic-" + string(rune('a'+sequence)), Sequence: sequence, IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour), SigningKeyID: "synthetic",
		Compatibility: bundle.Compatibility{AgentProtocol: []int{1}, ScannerVersions: map[string][]string{"trivy": {"0.77.0"}}}}
}

func contents(db string, updated time.Time) map[string]string {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = io.WriteString(w, db)
	_ = w.Close()
	return map[string]string{bundle.Catalogue: "{}", bundle.TrivyDB: z.String(), bundle.TrivyMetadata: `{"UpdatedAt":"` + updated.UTC().Format(time.RFC3339) + `"}`}
}

func (i installation) install(t *testing.T, m bundle.Manifest, key ed25519.PrivateKey, files map[string]string, tamper func([]byte) []byte) error {
	t.Helper()
	var out bytes.Buffer
	var paths []string
	for _, p := range []string{bundle.Catalogue, bundle.TrivyMetadata, bundle.TrivyDB} {
		if files[p] != "" {
			paths = append(paths, p)
		}
	}
	if err := bundle.Write(&out, m, key, paths, func(p string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(files[p])), nil }); err != nil {
		t.Fatal(err)
	}
	raw := out.Bytes()
	if tamper != nil {
		raw = tamper(raw)
	}
	path := filepath.Join(i.dir, "bundle.tar")
	_ = os.WriteFile(path, raw, 0o600)
	_, err := InstallBundle(i.c, path, i.keys, time.Now())
	return err
}

func (i installation) installed(t *testing.T) string {
	t.Helper()
	raw, _ := os.ReadFile(filepath.Join(i.c.TrivyDBDir, "db", "trivy.db"))
	if left, _ := filepath.Glob(filepath.Join(i.c.TrivyDBDir, ".db-new")); left != nil {
		t.Error("dossier de travail laissé")
	}
	return string(raw)
}

func TestBundleReplacesTheDatabaseInOneStep(t *testing.T) {
	i := newInstallation(t)
	now := time.Now().Truncate(time.Second)
	if err := i.install(t, manifest(1), i.key, contents("base un", now.Add(-time.Hour)), nil); err != nil || i.installed(t) != "base un" {
		t.Fatal(err, i.installed(t))
	}
	if d := (&Launcher{conf: i.c}).database(); d == nil || d.Stale || !d.UpdatedAt.Equal(now.Add(-time.Hour)) {
		t.Error("base installée non annoncée", d)
	}
	if info, _ := os.Stat(filepath.Join(i.c.TrivyDBDir, "db", "trivy.db")); info.Mode().Perm() != 0o644 {
		t.Error("base illisible par le compte des scanners", info.Mode())
	}
	if err := i.install(t, manifest(2), i.key, contents("base deux", now), nil); err != nil || i.installed(t) != "base deux" {
		t.Fatal(err, i.installed(t))
	}
}

func TestAnyDoubtKeepsTheInstalledDatabase(t *testing.T) {
	now := time.Now()
	good := contents("base neuve", now)
	without := func(path string) map[string]string {
		out := contents("base neuve", now)
		delete(out, path)
		return out
	}
	with := func(change func(*bundle.Manifest)) bundle.Manifest {
		m := manifest(5)
		change(&m)
		return m
	}
	for code, try := range map[string]func(installation) error{
		"UNKNOWN_KEY": func(i installation) error {
			return i.install(t, with(func(m *bundle.Manifest) { m.SigningKeyID = "x" }), i.key, good, nil)
		},
		"SIGNATURE_INVALID": func(i installation) error { return i.install(t, manifest(5), i.unknown, good, nil) },
		"EXPIRED": func(i installation) error {
			return i.install(t, with(func(m *bundle.Manifest) { m.ExpiresAt = now.Add(-time.Hour).UTC() }), i.key, good, nil)
		},
		"ISSUED_IN_FUTURE": func(i installation) error {
			return i.install(t, with(func(m *bundle.Manifest) { m.IssuedAt = now.Add(time.Hour).UTC() }), i.key, good, nil)
		},
		"SEQUENCE_TOO_LOW": func(i installation) error { return i.install(t, manifest(3), i.key, good, nil) },
		"INCOMPATIBLE": func(i installation) error {
			return i.install(t, with(func(m *bundle.Manifest) { m.Compatibility.ScannerVersions["trivy"] = []string{"9.9.9"} }), i.key, good, nil)
		},
		"DATABASE_MISSING": func(i installation) error { return i.install(t, manifest(5), i.key, without(bundle.TrivyDB), nil) },
		"DATABASE_INVALID": func(i installation) error {
			return i.install(t, manifest(5), i.key, contents("x", now.Add(48*time.Hour)), nil)
		},
		"CONTENT_MISMATCH": func(i installation) error {
			return i.install(t, manifest(5), i.key, good, func(b []byte) []byte { return bytes.Replace(b, []byte("UpdatedAt"), []byte("UpdatedBt"), 1) })
		},
		"ARCHIVE_TRUNCATED": func(i installation) error {
			return i.install(t, manifest(5), i.key, good, func(b []byte) []byte { return b[:3000] })
		},
		"UNEXPECTED_ENTRY": func(i installation) error {
			return i.install(t, manifest(5), i.key, good, func(b []byte) []byte { return append(b[:len(b)-1024], b...) })
		},
	} {
		t.Run(code, func(t *testing.T) {
			i := newInstallation(t)
			if err := i.install(t, manifest(4), i.key, contents("base en place", now), nil); err != nil {
				t.Fatal(err)
			}
			var r *bundle.Rejected
			if err := try(i); !errors.As(err, &r) || r.Code != code {
				t.Errorf("attendu %s : %v", code, err)
			}
			if got := i.installed(t); got != "base en place" {
				t.Error("base remplacée", got)
			}
		})
	}
	t.Run("clés modifiables par un autre compte", func(t *testing.T) {
		i := newInstallation(t)
		_ = os.Chmod(i.keys, 0o666)
		if err := i.install(t, manifest(1), i.key, good, nil); err == nil || i.installed(t) != "" {
			t.Error(err)
		}
	})
}
