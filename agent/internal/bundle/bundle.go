// Package bundle lit et écrit les bundles de connaissances signés (ADR-033). Le même fichier sert au serveur et à l'hôte de l'agent ;
// chacun vérifie lui-même la signature, avec ses propres clés.
package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/contracts"
)

// Contenus connus.
const (
	Catalogue     = "payload/catalog/eol.json"
	TrivyDB       = "payload/trivy/trivy.db.gz" // 2 Go sans compression
	TrivyMetadata = "payload/trivy/metadata.json"

	maxManifest = 4 << 20
	// Protocol est la version du protocole agent que cette version comprend.
	Protocol = 1
)

type File struct {
	Path            string     `json:"path"`
	SHA256          string     `json:"sha256"`
	Size            int64      `json:"size_bytes"`
	Source          string     `json:"source,omitempty"`
	SourceUpdatedAt *time.Time `json:"source_updated_at,omitempty"`
}

type Compatibility struct {
	AgentProtocol   []int               `json:"agent_protocol"`
	ScannerVersions map[string][]string `json:"scanner_versions"`
}

type Manifest struct {
	SchemaVersion int           `json:"schema_version"`
	BundleID      string        `json:"bundle_id"`
	Sequence      int64         `json:"sequence"`
	IssuedAt      time.Time     `json:"issued_at"`
	ExpiresAt     time.Time     `json:"expires_at"`
	SigningKeyID  string        `json:"signing_key_id"`
	Compatibility Compatibility `json:"compatibility"`
	Files         []File        `json:"files"`
}

// Keys associe un identifiant à une clé publique approuvée localement.
type Keys map[string]ed25519.PublicKey

// LoadKeys refuse tout le fichier au moindre doute.
func LoadKeys(path string) (Keys, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var encoded map[string]string
	if json.Unmarshal(raw, &encoded) != nil || len(encoded) == 0 {
		return nil, errors.New("fichier de clés vide ou invalide")
	}
	out := Keys{}
	for id, value := range encoded {
		key, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("clé publique %q invalide", id)
		}
		out[id] = key
	}
	return out, nil
}

// Rejected est un refus du bundle ; Code est le même que côté serveur.
type Rejected struct{ Code string }

func (r *Rejected) Error() string { return "bundle refusé : " + r.Code }

func reject(code string) error { return &Rejected{code} }

// Read vérifie le bundle et passe chaque fichier à sink, qui rend nil pour un fichier sans intérêt. Rien n'est remis à sink avant la
// vérification de la signature ; l'appelant ne doit rien activer avant que Read ait réussi en entier.
func Read(archive io.Reader, keys Keys, now time.Time, sink func(Manifest, File) (io.WriteCloser, error)) (Manifest, string, error) {
	var m Manifest
	t := tar.NewReader(archive)
	take := func(name string, limit int64) ([]byte, error) {
		h, err := entry(t, name)
		if err != nil {
			return nil, err
		}
		if h.Size > limit {
			return nil, reject("ENTRY_TOO_LARGE")
		}
		raw, err := io.ReadAll(t)
		if err != nil {
			return nil, reject("ARCHIVE_TRUNCATED")
		}
		return raw, nil
	}
	raw, err := take("manifest.json", maxManifest)
	if err != nil {
		return m, "", err
	}
	signature, err := take("manifest.sig", ed25519.SignatureSize)
	if err != nil {
		return m, "", err
	}
	// Seul champ lu avant la signature : il ne sert qu'à choisir une clé déjà connue.
	var id struct {
		Key string `json:"signing_key_id"`
	}
	if json.Unmarshal(raw, &id) != nil {
		return m, "", reject("JSON_INVALID")
	}
	key := keys[id.Key]
	if key == nil {
		return m, "", reject("UNKNOWN_KEY")
	}
	if !ed25519.Verify(key, raw, signature) {
		return m, "", reject("SIGNATURE_INVALID")
	}
	if contracts.Validate("bundle-manifest.v1.json", raw) != nil || json.Unmarshal(raw, &m) != nil {
		return m, "", reject("MANIFEST_INVALID")
	}
	switch {
	case !m.ExpiresAt.After(now):
		return m, "", reject("EXPIRED")
	case m.IssuedAt.After(now.Add(10 * time.Minute)):
		return m, "", reject("ISSUED_IN_FUTURE")
	case !slices.Contains(m.Compatibility.AgentProtocol, Protocol):
		return m, "", reject("INCOMPATIBLE")
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if seen[f.Path] {
			return m, "", reject("MANIFEST_INVALID")
		}
		seen[f.Path] = true
		h, err := entry(t, f.Path)
		if err != nil {
			return m, "", err
		}
		if h.Size != f.Size {
			return m, "", reject("CONTENT_MISMATCH")
		}
		if err := copyFile(t, m, f, sink); err != nil {
			return m, "", err
		}
	}
	if _, err := t.Next(); !errors.Is(err, io.EOF) {
		return m, "", reject("UNEXPECTED_ENTRY")
	}
	sum := sha256.Sum256(raw)
	return m, hex.EncodeToString(sum[:]), nil
}

func copyFile(r io.Reader, m Manifest, f File, sink func(Manifest, File) (io.WriteCloser, error)) error {
	out, err := sink(m, f)
	if err != nil {
		return err
	}
	h := sha256.New()
	to := io.Writer(h)
	if out != nil {
		to = io.MultiWriter(h, out)
	}
	n, err := io.Copy(to, r)
	if out != nil {
		err = errors.Join(err, out.Close())
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return reject("ARCHIVE_TRUNCATED")
	}
	if err != nil {
		return err
	}
	if n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return reject("CONTENT_MISMATCH")
	}
	return nil
}

// entry exige ce fichier ordinaire et aucun autre.
func entry(t *tar.Reader, name string) (*tar.Header, error) {
	h, err := t.Next()
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return nil, reject("ARCHIVE_TRUNCATED")
	case err != nil:
		return nil, reject("ARCHIVE_INVALID")
	case h.Typeflag != tar.TypeReg || h.Name != name:
		return nil, reject("UNEXPECTED_ENTRY")
	}
	return h, nil
}

// Write signe et écrit un bundle. open rend le contenu d'un fichier ; il est lu deux fois.
func Write(out io.Writer, m Manifest, key ed25519.PrivateKey, paths []string, open func(string) (io.ReadCloser, error)) error {
	m.Files = nil
	for _, path := range paths {
		r, err := open(path)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, r)
		if err := errors.Join(err, r.Close()); err != nil {
			return err
		}
		m.Files = append(m.Files, File{Path: path, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := contracts.Validate("bundle-manifest.v1.json", raw); err != nil {
		return err
	}
	w := tar.NewWriter(out)
	put := func(name string, size int64, r io.Reader) error {
		// ustar seulement : le serveur refuse toute extension de format.
		if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: size, Mode: 0o644, Format: tar.FormatUSTAR}); err != nil {
			return err
		}
		_, err := io.Copy(w, r)
		return err
	}
	if err := errors.Join(put("manifest.json", int64(len(raw)), bytes.NewReader(raw)), put("manifest.sig", ed25519.SignatureSize, bytes.NewReader(ed25519.Sign(key, raw)))); err != nil {
		return err
	}
	for _, f := range m.Files {
		r, err := open(f.Path)
		if err != nil {
			return err
		}
		if err := errors.Join(put(f.Path, f.Size, r), r.Close()); err != nil {
			return err
		}
	}
	return w.Close()
}
