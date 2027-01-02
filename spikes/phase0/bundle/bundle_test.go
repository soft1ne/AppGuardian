package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

var (
	now    = time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	lim    = Limits{MaxCompressed: 1 << 20, MaxDecompressed: 1 << 20, MaxFiles: 10}
	key    = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)) // SYNTHETIC
	trust  = map[string]ed25519.PublicKey{"k1": key.Public().(ed25519.PublicKey)}
	pay    = map[string][]byte{"payload/catalog/eol.json": []byte(`{}`), "licenses/NOTICE": []byte("SYNTHETIC")}
	source = Manifest{SchemaVersion: 1, BundleID: "b42", Sequence: 42, IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), SigningKeyID: "k1"}
)

func build(t *testing.T, m Manifest, k ed25519.PrivateKey) []byte {
	t.Helper()
	b, err := Build(m, pay, k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hashOf(t *testing.T, archive []byte) string {
	t.Helper()
	f, err := unpack(archive, lim)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(f["manifest.json"])
	return hex.EncodeToString(s[:])
}

func TestDeterministicAndAccepted(t *testing.T) {
	a, b := build(t, source, key), build(t, source, key)
	if !bytes.Equal(a, b) {
		t.Fatal("construction non déterministe")
	}
	if _, err := Verify(a, trust, Accepted{MaxSequence: 41}, now, lim); err != nil {
		t.Fatal(err)
	}
	// Réimport identique : idempotent.
	if _, err := Verify(a, trust, Accepted{42, hashOf(t, a)}, now, lim); err != nil {
		t.Fatal(err)
	}
}

func TestRejections(t *testing.T) {
	mod := func(f func(*Manifest)) Manifest { m := source; f(&m); return m }
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	good := build(t, source, key)
	repack := func(f func(map[string][]byte)) []byte {
		files, _ := unpack(good, lim)
		f(files)
		var hs []tar.Header
		var ds [][]byte
		for n, d := range files {
			hs, ds = append(hs, tar.Header{Name: n}), append(ds, d)
		}
		out, _ := Pack(hs, ds)
		return out
	}
	entry := func(h tar.Header, d []byte) []byte { out, _ := Pack([]tar.Header{h}, [][]byte{d}); return out }
	cases := map[string]struct {
		archive []byte
		last    Accepted
		want    error
	}{
		"clé inconnue":       {build(t, mod(func(m *Manifest) { m.SigningKeyID = "evil" }), other), Accepted{}, ErrUnknownKey},
		"mauvaise signature": {build(t, source, other), Accepted{}, ErrSignature},
		"manifest resérialisé": {repack(func(f map[string][]byte) {
			var v any
			_ = json.Unmarshal(f["manifest.json"], &v)
			f["manifest.json"], _ = json.MarshalIndent(v, "", " ")
		}), Accepted{}, ErrSignature},
		"payload altéré":      {repack(func(f map[string][]byte) { f["payload/catalog/eol.json"] = []byte(`[]`) }), Accepted{}, ErrContent},
		"fichier en trop":     {repack(func(f map[string][]byte) { f["payload/extra"] = nil }), Accepted{}, ErrContent},
		"fichier manquant":    {repack(func(f map[string][]byte) { delete(f, "licenses/NOTICE") }), Accepted{}, ErrContent},
		"expiré":              {build(t, mod(func(m *Manifest) { m.ExpiresAt = now }), key), Accepted{}, ErrExpired},
		"futur":               {build(t, mod(func(m *Manifest) { m.IssuedAt = now.Add(time.Hour) }), key), Accepted{}, ErrFuture},
		"downgrade":           {good, Accepted{43, "x"}, ErrDowngrade},
		"même séquence autre": {good, Accepted{42, "x"}, ErrDowngrade},
		"schéma inconnu":      {build(t, mod(func(m *Manifest) { m.SchemaVersion = 2 }), key), Accepted{}, ErrManifest},
		"traversal":           {entry(tar.Header{Name: "../evil"}, nil), Accepted{}, ErrUnsafeEntry},
		"chemin absolu":       {entry(tar.Header{Name: "/etc/evil"}, nil), Accepted{}, ErrUnsafeEntry},
		"lien symbolique":     {entry(tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc"}, nil), Accepted{}, ErrUnsafeEntry},
		"bombe":               {entry(tar.Header{Name: "z"}, make([]byte, 2<<20)), Accepted{}, ErrLimit},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(c.archive, trust, c.last, now, lim); !errors.Is(err, c.want) {
				t.Fatalf("obtenu %v, attendu %v", err, c.want)
			}
		})
	}
}
