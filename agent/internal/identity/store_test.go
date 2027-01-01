package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soft1ne/appguardian/agent/internal/contracts"
)

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s := Store{Path: filepath.Join(dir, "token")}
	first, second := contracts.Secret("agt_"+strings.Repeat("A", 43)), contracts.Secret("agt_"+strings.Repeat("B", 43))
	if err := s.CheckWritable(); err != nil || s.Exists() {
		t.Fatal("CheckWritable ne doit rien créer", err)
	}
	for _, v := range []contracts.Secret{first, second} {
		if err := s.Save(v); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Load(); err != nil || got != v {
			t.Fatal("relecture", err)
		}
	}
	info, _ := os.Stat(s.Path)
	if info.Mode().Perm() != 0o600 {
		t.Fatal(info.Mode())
	}
	if err := s.Save("court"); err == nil {
		t.Fatal("jeton invalide enregistré")
	}
	if got, _ := s.Load(); got != second {
		t.Fatal("ancien jeton perdu")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatal("fichiers temporaires restants", entries)
	}
	_ = os.Chmod(s.Path, 0o644)
	if _, err := s.Load(); err == nil {
		t.Fatal("jeton lisible par tous accepté")
	}
	_ = os.Chmod(s.Path, 0o600)
	link := Store{Path: filepath.Join(dir, "lien")}
	_ = os.Symlink(s.Path, link.Path)
	if _, err := link.Load(); err == nil {
		t.Fatal("lien symbolique accepté")
	}
	if os.Getuid() != 0 {
		_ = os.Chmod(dir, 0o500)
		defer func() { _ = os.Chmod(dir, 0o700) }() // sinon TempDir ne peut pas être nettoyé hors root
		if s.CheckWritable() == nil {
			t.Fatal("répertoire non modifiable non détecté")
		}
	}
}
