package launcher

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits borne une archive reçue. Files compte aussi les dossiers, même implicites : chacun consomme un inode.
// L'agent applique déjà les siennes ; le lanceur ne lui fait pas confiance.
type Limits struct {
	Bytes int64
	Files int
}

const (
	maxDepth = 64
	maxName  = 1024
)

// ErrArchive couvre tout refus. Le nom fautif n'est pas cité : il vient d'un dépôt client.
var ErrArchive = errors.New("archive refusée")

func refuse(reason string) error { return fmt.Errorf("%w : %s", ErrArchive, reason) }

// toolConfig liste les fichiers par lesquels un dépôt pourrait faire taire un scanner.
// Ils sont retirés et signalés : un dépôt ne règle pas sa propre analyse.
var toolConfig = map[string]bool{".gitleaksignore": true, ".gitleaks.toml": true, ".trivyignore": true, ".trivyignore.yaml": true, "trivy.yaml": true, ".syft.yaml": true, ".syft": true}

// folders crée les dossiers manquants et les compte.
type folders struct {
	root *os.Root
	last string
	add  func() error
}

func (f *folders) make(dir string) error {
	if dir == "." || dir == f.last {
		return nil
	}
	if info, err := f.root.Lstat(dir); err == nil {
		if !info.IsDir() {
			return refuse("dossier en conflit")
		}
		f.last = dir
		return nil
	}
	if err := f.make(path.Dir(dir)); err != nil {
		return err
	}
	if err := f.add(); err != nil {
		return err
	}
	if err := f.root.Mkdir(dir, 0o755); err != nil {
		return refuse("dossier en conflit")
	}
	f.last = dir
	return nil
}

// extract n'accepte que dossiers et fichiers ordinaires, sous dir, sans jamais écraser.
func extract(ctx context.Context, r io.Reader, dir string, l Limits) (ignored bool, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false, err
	}
	defer root.Close()
	// Les en-têtes comptent aussi : une archive de millions d'entrées vides reste bornée.
	bounded := &io.LimitedReader{R: r, N: l.Bytes + int64(l.Files)*2048 + 1<<20}
	t := tar.NewReader(bounded)
	remaining, entries := l.Bytes, 0
	add := func() error {
		if entries++; entries > l.Files {
			return refuse("trop de fichiers ou de dossiers")
		}
		return nil
	}
	dirs := folders{root: root, add: add}
	for {
		if cause := context.Cause(ctx); cause != nil {
			return ignored, cause
		}
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ignored, refuse("format tar invalide, tronqué ou trop volumineux")
		}
		name := strings.TrimSuffix(h.Name, "/")
		if name == "" || len(name) > maxName || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) ||
			strings.Contains(name, `\`) || !filepath.IsLocal(name) || path.Clean(name) != name || strings.Count(name, "/") >= maxDepth {
			return ignored, refuse("nom interdit")
		}
		if err := add(); err != nil {
			return ignored, err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := dirs.make(name); err != nil {
				return ignored, err
			}
			continue
		case tar.TypeReg:
		default:
			return ignored, refuse("type d'entrée interdit")
		}
		if remaining -= h.Size; h.Size < 0 || remaining < 0 {
			return ignored, refuse("taille maximale dépassée")
		}
		if toolConfig[name] {
			ignored = true
			continue
		}
		if err := dirs.make(path.Dir(name)); err != nil {
			return ignored, err
		}
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return ignored, refuse("fichier en double ou en conflit")
		}
		_, err = io.Copy(f, t)
		if closed := f.Close(); err == nil {
			err = closed
		}
		if err != nil {
			return ignored, refuse("contenu tronqué ou disque plein")
		}
	}
	// Lire jusqu'au bout permet aussi au serveur HTTP de détecter le départ du client.
	_, err = io.Copy(io.Discard, bounded)
	return ignored, err
}
