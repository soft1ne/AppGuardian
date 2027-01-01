package launcher

import (
	"archive/tar"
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

// Limits borne une archive reçue. L'agent applique déjà les siennes ; le lanceur ne lui fait pas confiance.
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

// extract n'accepte que dossiers et fichiers ordinaires, sous dir, sans jamais écraser.
func extract(r io.Reader, dir string, l Limits) (ignored bool, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false, err
	}
	defer root.Close()
	// Les en-têtes comptent aussi : une archive de millions d'entrées vides reste bornée.
	bounded := &io.LimitedReader{R: r, N: l.Bytes + int64(l.Files)*2048 + 1<<20}
	t := tar.NewReader(bounded)
	remaining, files := l.Bytes, 0
	for {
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
		if files++; files > l.Files {
			return ignored, refuse("trop de fichiers")
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return ignored, refuse("dossier en conflit")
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
		if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
			return ignored, refuse("dossier en conflit")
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
