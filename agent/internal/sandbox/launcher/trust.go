package launcher

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// trusted refuse un chemin qu'un autre utilisateur que root pourrait remplacer. Chaque dossier compte : pouvoir écrire dans un
// parent suffit à échanger l'outil, la base ou le socket. Un dossier partagé reste admis s'il est « sticky » (/tmp).
// Un lien est suivi, mais le lien et sa cible doivent tous deux être sûrs.
func trusted(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	for _, p := range []string{filepath.Clean(path), resolved} {
		for {
			info, err := os.Lstat(p)
			if err != nil {
				return err
			}
			owner := info.Sys().(*syscall.Stat_t).Uid
			writable := info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSymlink == 0
			if owner != 0 || (writable && (!info.IsDir() || info.Mode()&os.ModeSticky == 0)) {
				return fmt.Errorf("%s doit appartenir à root et n'être modifiable que par lui", p)
			}
			if p == "/" {
				break
			}
			p = filepath.Dir(p)
		}
	}
	return nil
}
