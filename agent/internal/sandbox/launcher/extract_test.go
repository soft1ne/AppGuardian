package launcher

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, body, link string
	kind             byte
}

func archive(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		if e.kind == 0 {
			e.kind = tar.TypeReg
		}
		if err := w.WriteHeader(&tar.Header{Name: e.name, Typeflag: e.kind, Linkname: e.link, Size: int64(len(e.body)), Mode: 0o777}); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, e.body)
	}
	_ = w.Close()
	return b.Bytes()
}

func TestExtractRefusesHostileArchives(t *testing.T) {
	limits := Limits{Bytes: 1000, Files: 5}
	many := make([]entry, 6)
	for i := range many {
		many[i] = entry{name: strings.Repeat("a", i+1)}
	}
	whole := archive(t, entry{name: "a", body: strings.Repeat("x", 900)})
	for name, raw := range map[string][]byte{
		"traversée":              archive(t, entry{name: "../evasion", body: "x"}),
		"traversée interne":      archive(t, entry{name: "a/../../evasion", body: "x"}),
		"chemin absolu":          archive(t, entry{name: "/etc/evasion", body: "x"}),
		"barre inverse":          archive(t, entry{name: `..\evasion`, body: "x"}),
		"caractère de contrôle":  archive(t, entry{name: "a\nb", body: "x"}),
		"lien symbolique":        archive(t, entry{name: "l", kind: tar.TypeSymlink, link: "/etc"}),
		"lien puis écriture":     archive(t, entry{name: "l", kind: tar.TypeSymlink, link: "/tmp"}, entry{name: "l/evasion", body: "x"}),
		"lien physique":          archive(t, entry{name: "l", kind: tar.TypeLink, link: "/etc/passwd"}),
		"périphérique":           archive(t, entry{name: "d", kind: tar.TypeBlock}),
		"fifo":                   archive(t, entry{name: "f", kind: tar.TypeFifo}),
		"doublon":                archive(t, entry{name: "a", body: "x"}, entry{name: "a", body: "y"}),
		"fichier devenu dossier": archive(t, entry{name: "a", body: "x"}, entry{name: "a/b", body: "y"}),
		"trop de fichiers":       archive(t, many...),
		"trop gros":              archive(t, entry{name: "a", body: strings.Repeat("x", 600)}, entry{name: "b", body: strings.Repeat("x", 600)}),
		"trop profond":           archive(t, entry{name: strings.Repeat("d/", 80) + "f", body: "x"}),
		"tronquée":               whole[:700],
		"pas un tar":             bytes.Repeat([]byte("x"), 2048),
	} {
		parent := t.TempDir()
		dir := filepath.Join(parent, "in")
		_ = os.Mkdir(dir, 0o700)
		if _, err := extract(bytes.NewReader(raw), dir, limits); !errors.Is(err, ErrArchive) {
			t.Errorf("%s : acceptée (%v)", name, err)
		}
		if found, _ := filepath.Glob(filepath.Join(parent, "evasion")); len(found) > 0 {
			t.Errorf("%s : fichier écrit hors du dossier", name)
		}
	}
}

func TestExtractKeepsContentAndDropsScannerConfiguration(t *testing.T) {
	dir := t.TempDir()
	ignored, err := extract(bytes.NewReader(archive(t, entry{name: "src/", kind: tar.TypeDir}, entry{name: "src/a.txt", body: "contenu"},
		entry{name: ".gitleaks.toml", body: "x"}, entry{name: "sub/.gitleaksignore", body: "x"})), dir, Limits{Bytes: 1000, Files: 10})
	if err != nil || !ignored {
		t.Fatal(ignored, err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "src/a.txt")); string(got) != "contenu" {
		t.Error("contenu perdu")
	}
	if _, err := os.Stat(filepath.Join(dir, ".gitleaks.toml")); err == nil {
		t.Error("configuration du dépôt conservée")
	}
}
