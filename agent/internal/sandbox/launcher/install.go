package launcher

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"github.com/soft1ne/appguardian/agent/internal/bundle"
)

// installed est écrit à côté de la base, et remplacé avec elle.
type installed struct {
	BundleID string `json:"bundle_id"`
	Sequence int64  `json:"sequence"`
	SHA256   string `json:"manifest_sha256"`
}

// InstallBundle vérifie un bundle signé puis remplace la base Trivy d'un seul geste. Au moindre refus, la base en place ne change pas.
func InstallBundle(c Config, archive, keyFile string, now time.Time) (bundle.Manifest, error) {
	var m bundle.Manifest
	for _, path := range []string{c.TrivyDBDir, keyFile} {
		if err := trusted(path); err != nil {
			return m, fmt.Errorf("chemin non sûr : %w", err)
		}
	}
	keys, err := bundle.LoadKeys(keyFile)
	if err != nil {
		return m, err
	}
	var tools map[string]tool
	if err := json.Unmarshal(pinned, &tools); err != nil {
		return m, err
	}
	lock, err := os.Open(c.TrivyDBDir)
	if err != nil {
		return m, err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return m, errors.New("une autre installation est en cours")
	}
	in, err := os.Open(archive)
	if err != nil {
		return m, err
	}
	defer in.Close()
	current, fresh := filepath.Join(c.TrivyDBDir, "db"), filepath.Join(c.TrivyDBDir, ".db-new")
	if err := os.RemoveAll(fresh); err != nil {
		return m, err
	}
	defer os.RemoveAll(fresh) // y compris l'ancienne base, une fois l'échange fait
	if err := os.Mkdir(fresh, 0o755); err != nil {
		return m, err
	}
	// Lisible par le compte sans droits qui exécute Trivy.
	if err := os.Chmod(fresh, 0o755); err != nil {
		return m, err
	}
	names := map[string]string{bundle.TrivyDB: "trivy.db", bundle.TrivyMetadata: "metadata.json"}
	m, sum, err := bundle.Read(in, keys, now, func(m bundle.Manifest, f bundle.File) (io.WriteCloser, error) {
		if !slices.Contains(m.Compatibility.ScannerVersions["trivy"], tools["trivy"].Version) {
			return nil, &bundle.Rejected{Code: "INCOMPATIBLE"}
		}
		name := names[f.Path]
		if name == "" {
			return nil, nil
		}
		delete(names, f.Path)
		out, err := create(filepath.Join(fresh, name))
		if err != nil || f.Path != bundle.TrivyDB {
			return out, err
		}
		return inflate(out, fresh), nil
	})
	if err != nil {
		return m, err
	}
	if len(names) > 0 {
		return m, &bundle.Rejected{Code: "DATABASE_MISSING"}
	}
	var last installed
	if raw, err := os.ReadFile(filepath.Join(current, "bundle.json")); err == nil && json.Unmarshal(raw, &last) != nil {
		return m, errors.New("état de la base installée illisible")
	}
	if last.SHA256 == sum {
		return m, nil
	}
	if m.Sequence <= last.Sequence {
		return m, &bundle.Rejected{Code: "SEQUENCE_TOO_LOW"}
	}
	var meta struct{ UpdatedAt time.Time }
	raw, err := os.ReadFile(filepath.Join(fresh, "metadata.json"))
	if err != nil || json.Unmarshal(raw, &meta) != nil || meta.UpdatedAt.IsZero() || meta.UpdatedAt.After(now.Add(time.Hour)) {
		return m, &bundle.Rejected{Code: "DATABASE_INVALID"}
	}
	state, err := json.Marshal(installed{m.BundleID, m.Sequence, sum})
	if err != nil {
		return m, err
	}
	w, err := create(filepath.Join(fresh, "bundle.json"))
	if err != nil {
		return m, err
	}
	_, err = w.Write(state)
	if err := errors.Join(err, w.Close()); err != nil {
		return m, err
	}
	// Échange atomique : une analyse voit l'ancienne base ou la nouvelle, jamais un mélange. Le lanceur refuse un rapport si la base a changé entre-temps.
	err = unix.Renameat2(unix.AT_FDCWD, fresh, unix.AT_FDCWD, current, unix.RENAME_EXCHANGE)
	if errors.Is(err, unix.ENOENT) {
		err = os.Rename(fresh, current)
	}
	return m, errors.Join(err, lock.Sync())
}

const (
	maxDatabase = 16 << 30
	spare       = 1 << 30 // laissé libre : un disque plein toucherait tout l'hôte
)

// inflater décompresse au fil de l'eau un contenu dont la signature est déjà vérifiée.
type inflater struct {
	*io.PipeWriter
	done chan error
}

func (i inflater) Close() error { return errors.Join(i.PipeWriter.Close(), <-i.done) }

func inflate(out io.WriteCloser, dir string) io.WriteCloser {
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := func() error {
			z, err := gzip.NewReader(r)
			if err != nil {
				return &bundle.Rejected{Code: "DATABASE_INVALID"}
			}
			for total := int64(0); total < maxDatabase; {
				var s unix.Statfs_t
				if err := unix.Statfs(dir, &s); err != nil || s.Bavail*uint64(s.Bsize) < spare {
					return errCapacity
				}
				n, err := io.CopyN(out, z, 64<<20)
				if total += n; errors.Is(err, io.EOF) {
					return nil
				} else if err != nil {
					return &bundle.Rejected{Code: "DATABASE_INVALID"}
				}
			}
			return &bundle.Rejected{Code: "DATABASE_TOO_LARGE"}
		}()
		_ = r.CloseWithError(err)
		if err == nil {
			_ = r.CloseWithError(io.ErrClosedPipe)
		}
		done <- errors.Join(err, out.Close())
	}()
	return inflater{w, done}
}

// durable ne rend la main qu'une fois le contenu sur le disque.
type durable struct{ *os.File }

func (d durable) Close() error { return errors.Join(d.Sync(), d.File.Close()) }

func create(path string) (io.WriteCloser, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return durable{f}, f.Chmod(0o644)
}
