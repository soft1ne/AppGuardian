// Package bundle est le spike de la phase 0 pour ADR-011 : format v1 des bundles
// de connaissances, signature détachée Ed25519 et règles d'acceptation.
// Ce n'est PAS l'importateur produit (phase 5) ; il prouve les mécanismes.
package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

type File struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

type Manifest struct {
	SchemaVersion int       `json:"schema_version"`
	BundleID      string    `json:"bundle_id"`
	Sequence      int64     `json:"sequence"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	SigningKeyID  string    `json:"signing_key_id"`
	Files         []File    `json:"files"`
}

type Limits struct {
	MaxCompressed, MaxDecompressed int64
	MaxFiles                       int
}

// Accepted décrit le dernier bundle accepté (séquence maximale conservée même après rollback).
type Accepted struct {
	MaxSequence    int64
	ManifestSHA256 string
}

var (
	ErrUnknownKey  = errors.New("clé de signature inconnue")
	ErrSignature   = errors.New("signature invalide")
	ErrContent     = errors.New("contenu non conforme au manifest")
	ErrUnsafeEntry = errors.New("entrée d'archive interdite")
	ErrLimit       = errors.New("limite dépassée")
	ErrExpired     = errors.New("bundle expiré")
	ErrFuture      = errors.New("bundle émis dans le futur")
	ErrDowngrade   = errors.New("séquence inférieure ou égale")
	ErrManifest    = errors.New("manifest invalide")
)

// Build produit une archive déterministe ; la signature porte sur les octets exacts du manifest.
func Build(m Manifest, payload map[string][]byte, key ed25519.PrivateKey) ([]byte, error) {
	m.Files = nil
	names := make([]string, 0, len(payload))
	for name := range payload {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		sum := sha256.Sum256(payload[name])
		m.Files = append(m.Files, File{name, hex.EncodeToString(sum[:]), int64(len(payload[name]))})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	entries := []tar.Header{{Name: "manifest.json"}, {Name: "manifest.sig"}}
	data := [][]byte{raw, ed25519.Sign(key, raw)}
	for _, name := range names {
		entries = append(entries, tar.Header{Name: name})
		data = append(data, payload[name])
	}
	return Pack(entries, data)
}

func Pack(entries []tar.Header, data [][]byte) ([]byte, error) {
	var out bytes.Buffer
	zw, err := zstd.NewWriter(&out, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)
	for i, h := range entries {
		h.Mode, h.Format = 0o644, tar.FormatPAX
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		h.Size = int64(len(data[i]))
		if err := tw.WriteHeader(&h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data[i]); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func unpack(archive []byte, lim Limits) (map[string][]byte, error) {
	if int64(len(archive)) > lim.MaxCompressed {
		return nil, ErrLimit
	}
	zr, err := zstd.NewReader(bytes.NewReader(archive), zstd.WithDecoderMaxMemory(64<<20))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	// Borne globale, en-têtes compris : neutralise les bombes de décompression.
	tr := tar.NewReader(io.LimitReader(zr, lim.MaxDecompressed))
	files, total := map[string][]byte{}, int64(0)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrContent, err)
		}
		if h.Typeflag != tar.TypeReg || path.IsAbs(h.Name) || path.Clean(h.Name) != h.Name ||
			h.Name == ".." || strings.HasPrefix(h.Name, "../") || strings.ContainsAny(h.Name, "\\\x00") {
			return nil, fmt.Errorf("%w: %q", ErrUnsafeEntry, h.Name)
		}
		if _, dup := files[h.Name]; dup {
			return nil, fmt.Errorf("%w: doublon %q", ErrUnsafeEntry, h.Name)
		}
		total += h.Size
		if len(files) >= lim.MaxFiles || total > lim.MaxDecompressed {
			return nil, ErrLimit
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrContent, err)
		}
		files[h.Name] = b
	}
}

// Verify applique les contrôles dans l'ordre : limites, signature (avant tout parsing
// du manifest hors identifiant de clé), contenu exact, dates, séquence.
func Verify(archive []byte, trust map[string]ed25519.PublicKey, last Accepted, now time.Time, lim Limits) (*Manifest, error) {
	files, err := unpack(archive, lim)
	if err != nil {
		return nil, err
	}
	raw := files["manifest.json"]
	var hint struct {
		KeyID string `json:"signing_key_id"`
	}
	if err := json.Unmarshal(raw, &hint); err != nil {
		return nil, ErrManifest
	}
	pub, ok := trust[hint.KeyID]
	if !ok {
		return nil, ErrUnknownKey
	}
	if !ed25519.Verify(pub, raw, files["manifest.sig"]) {
		return nil, ErrSignature
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || m.SchemaVersion != 1 {
		return nil, ErrManifest
	}
	delete(files, "manifest.json")
	delete(files, "manifest.sig")
	if len(files) != len(m.Files) {
		return nil, fmt.Errorf("%w: couverture inexacte", ErrContent)
	}
	for _, f := range m.Files {
		b, ok := files[f.Path]
		sum := sha256.Sum256(b)
		if !ok || int64(len(b)) != f.SizeBytes || hex.EncodeToString(sum[:]) != f.SHA256 {
			return nil, fmt.Errorf("%w: %s", ErrContent, f.Path)
		}
	}
	if !now.Before(m.ExpiresAt) {
		return nil, ErrExpired
	}
	if m.IssuedAt.After(now.Add(10 * time.Minute)) {
		return nil, ErrFuture
	}
	sum := sha256.Sum256(raw)
	if m.Sequence <= last.MaxSequence && hex.EncodeToString(sum[:]) != last.ManifestSHA256 {
		return nil, ErrDowngrade
	}
	return &m, nil
}
