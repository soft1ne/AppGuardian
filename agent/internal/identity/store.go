// Package identity conserve le jeton machine sur disque.
package identity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/soft1ne/appguardian/agent/internal/contracts"
)

// Store écrit le jeton de façon atomique : un arrêt brutal laisse l'ancien ou le nouveau, jamais un fichier tronqué.
type Store struct{ Path string }

var token = regexp.MustCompile(`^agt_[A-Za-z0-9_-]{43,128}$`)

func (s Store) Load() (contracts.Secret, error) {
	info, err := os.Lstat(s.Path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("le fichier de jeton doit être un fichier ordinaire en mode 0600")
	}
	raw, err := os.ReadFile(s.Path)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(raw))
	if !token.MatchString(value) {
		return "", errors.New("le fichier de jeton est invalide")
	}
	return contracts.Secret(value), nil
}

func (s Store) Save(value contracts.Secret) error {
	if !token.MatchString(value.Reveal()) {
		return errors.New("jeton reçu invalide")
	}
	return s.write(value.Reveal()+"\n", true)
}

// CheckWritable évite de découvrir au moment de la rotation que le jeton ne peut pas être remplacé.
func (s Store) CheckWritable() error { return s.write("", false) }

func (s Store) Exists() bool {
	_, err := os.Lstat(s.Path)
	return err == nil
}

func (s Store) write(content string, commit bool) (err error) {
	f, err := os.CreateTemp(filepath.Dir(s.Path), ".guardian-token-*") // créé en 0600
	if err != nil {
		return fmt.Errorf("répertoire du jeton non modifiable : %w", err)
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name()) // sans effet après renommage
	}()
	if !commit {
		return nil
	}
	if _, err = f.WriteString(content); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.Path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(s.Path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
