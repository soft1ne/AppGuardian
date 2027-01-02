package source

import (
	"context"
	"io"
	"net/http"
	"strings"

	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/storage/filesystem"
)

// Files lit les fichiers ordinaires choisis par wants, sans rien écrire. Un fichier trop grand ou trop nombreux est une erreur, jamais un oubli.
func (s *Snapshot) Files(ctx context.Context, wants func(path string) bool, maxCount int, maxBytes int64) (map[string][]byte, error) {
	out, entries := map[string][]byte{}, 0
	var walk func(tree *object.Tree, prefix string, depth int) error
	walk = func(tree *object.Tree, prefix string, depth int) error {
		for _, e := range tree.Entries {
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			if entries++; entries > maxFiles {
				return tooLarge()
			}
			name := prefix + e.Name
			if e.Name == "" || e.Name == "." || e.Name == ".." || strings.ContainsAny(e.Name, `/\`) || len(name) > 1024 {
				continue
			}
			if e.Mode == filemode.Dir && depth < maxDepth && e.Name != "node_modules" && e.Name != "vendor" {
				child, err := object.GetTree(s.store, e.Hash)
				if err != nil {
					return fail("INVALID_INPUT", "arborescence Git incomplète", false)
				}
				if err := walk(child, name+"/", depth+1); err != nil {
					return err
				}
			}
			if (e.Mode != filemode.Regular && e.Mode != filemode.Executable && e.Mode != filemode.Deprecated) || !wants(name) {
				continue
			}
			blob, err := object.GetBlob(s.store, e.Hash)
			if err != nil {
				return fail("INVALID_INPUT", "contenu Git incomplet", false)
			}
			if blob.Size > maxBytes || len(out) == maxCount {
				return tooLarge()
			}
			r, err := blob.Reader()
			if err != nil {
				return fail("INVALID_INPUT", "contenu Git illisible", false)
			}
			raw, err := io.ReadAll(r)
			_ = r.Close()
			if err != nil {
				return fail("INVALID_INPUT", "contenu Git illisible", false)
			}
			out[name] = raw
		}
		return nil
	}
	return out, walk(s.tree, "", 0)
}

// Objects donne au publicateur, et à lui seul, de quoi ajouter des objets au commit de base.
func (s *Snapshot) Objects() (*filesystem.Storage, *object.Tree) { return s.store, s.tree }

// Remote décrit l'accès au dépôt. Seul le publicateur s'en sert pour écrire ; les autres programmes n'ont que des jetons de lecture.
type Remote struct {
	HTTP      *http.Client
	Endpoint  *transport.Endpoint
	Auth      transport.AuthMethod
	API       string
	Authorize func(http.Header)
}

func (h *Host) Remote(p Project) (Remote, error) {
	endpoint, err := transport.NewEndpoint("https://" + h.conn.Host + "/" + p.Path + ".git")
	if err != nil {
		return Remote{}, fail("INVALID_INPUT", "adresse du dépôt invalide", false)
	}
	client := *h.http
	client.Transport = bounded{h.http.Transport, 64 << 20}
	return Remote{&client, endpoint, h.gitAuth(), h.provider.base(h.conn.Host), func(header http.Header) { h.provider.authorize(header, h.token.Reveal()) }}, nil
}

// GitError et Status classent une panne comme le reste de ce paquet.
func GitError(ctx context.Context, err error) error { return gitError(ctx, err) }
func Status(code int) error                         { return status(code) }
func NetworkError(ctx context.Context, err error) error {
	return network(ctx, err)
}
