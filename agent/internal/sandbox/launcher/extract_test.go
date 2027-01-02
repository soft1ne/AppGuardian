package launcher

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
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

// sparse annonce un fichier creux de 1 Tio dans une archive de quelques octets.
func sparse(t *testing.T) []byte {
	t.Helper()
	records := "22 GNU.sparse.major=1\n22 GNU.sparse.minor=0\n30 GNU.sparse.name=creux.bin\n39 GNU.sparse.realsize=1099511627776\n"
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	_ = w.WriteHeader(&tar.Header{Name: "pax", Typeflag: tar.TypeReg, Size: int64(len(records))})
	_, _ = io.WriteString(w, records)
	_ = w.WriteHeader(&tar.Header{Name: "creux.bin", Typeflag: tar.TypeReg, Size: 512})
	_, _ = w.Write([]byte("1\n0\n0\n" + strings.Repeat("\x00", 506)))
	_ = w.Close()
	raw := b.Bytes()
	raw[156] = tar.TypeXHeader // l'écriture directe de ces enregistrements est refusée par archive/tar
	sum := 0
	copy(raw[148:156], "        ")
	for _, c := range raw[:512] {
		sum += int(c)
	}
	copy(raw[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return raw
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
		"creux géant":            sparse(t),
		"tronquée":               whole[:700],
		"pas un tar":             bytes.Repeat([]byte("x"), 2048),
	} {
		parent := t.TempDir()
		dir := filepath.Join(parent, "in")
		_ = os.Mkdir(dir, 0o700)
		if _, err := extract(context.Background(), bytes.NewReader(raw), dir, limits); !errors.Is(err, ErrArchive) {
			t.Errorf("%s : acceptée (%v)", name, err)
		}
		if found, _ := filepath.Glob(filepath.Join(parent, "evasion")); len(found) > 0 {
			t.Errorf("%s : fichier écrit hors du dossier", name)
		}
	}
}

func TestExtractKeepsContentAndDropsScannerConfiguration(t *testing.T) {
	dir := t.TempDir()
	ignored, err := extract(context.Background(), bytes.NewReader(archive(t, entry{name: "src/", kind: tar.TypeDir}, entry{name: "src/a.txt", body: "contenu"},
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
