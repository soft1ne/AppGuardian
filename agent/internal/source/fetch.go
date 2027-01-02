package source

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/filesystem"
)

const (
	maxDepth = 64
	maxFiles = 200_000
)

// ProjectKey est l'identifiant stable du projet, indépendant de son nom.
func ProjectKey(p Project) string { return strconv.FormatInt(p.ID, 10) }

var errTooLarge = errors.New("dépôt trop volumineux")

func tooLarge() error {
	return fail("LIMIT_EXCEEDED", "dépôt au-delà de la taille ou du nombre de fichiers autorisés", false)
}

// Snapshot est un commit exact, sans copie de travail : ni hook, ni filtre, ni sous-module, ni LFS ne peut s'exécuter.
type Snapshot struct {
	Commit string
	tree   *object.Tree
	store  *filesystem.Storage
	dir    string
	max    int64
}

func (s *Snapshot) Close() { _ = s.store.Close(); _ = os.RemoveAll(s.dir) }

// bounded coupe la réponse de l'hôte Git au-delà du plafond de la mission.
type bounded struct {
	base http.RoundTripper
	max  int64
}

func (b bounded) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := b.base.RoundTrip(r)
	if err == nil {
		resp.Body = &body{ReadCloser: resp.Body, left: b.max}
	}
	return resp, err
}

type body struct {
	io.ReadCloser
	left int64
}

func (b *body) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errTooLarge
	}
	n, err := b.ReadCloser.Read(p[:min(int64(len(p)), b.left)])
	b.left -= int64(n)
	return n, err
}

// Fetch télécharge un seul commit dans workDir. L'identifiant demandé garantit le contenu : chaque objet est vérifié par son empreinte.
func (h *Host) Fetch(ctx context.Context, p Project, commit, workDir string, maxBytes int64) (_ *Snapshot, err error) {
	if len(commit) != 40 {
		return nil, fail("INVALID_INPUT", "dépôts au format SHA-256 non pris en charge", false)
	}
	dir, err := os.MkdirTemp(workDir, "fetch-")
	if err != nil {
		return nil, fail("TRANSIENT_STORAGE", "espace de travail indisponible", true)
	}
	store := filesystem.NewStorageWithOptions(osfs.New(dir, osfs.WithBoundOS()), cache.NewObjectLRU(16*cache.MiByte), filesystem.Options{ExclusiveAccess: true, LargeObjectThreshold: 1 << 20})
	s := &Snapshot{Commit: commit, store: store, dir: dir, max: maxBytes}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	endpoint, err := transport.NewEndpoint("https://" + h.conn.Host + "/" + p.Path + ".git")
	if err != nil {
		return nil, fail("INVALID_INPUT", "adresse du dépôt invalide", false)
	}
	client := *h.http
	client.Transport = bounded{h.http.Transport, maxBytes}
	session, err := githttp.NewClientWithOptions(&client, &githttp.ClientOptions{RedirectPolicy: githttp.NoFollowRedirects}).
		NewUploadPackSession(endpoint, h.gitAuth())
	if err != nil {
		return nil, network(ctx, err)
	}
	defer session.Close()
	refs, err := session.AdvertisedReferencesContext(ctx)
	if err != nil {
		return nil, gitError(ctx, err)
	}
	request := packp.NewUploadPackRequestFromCapabilities(refs.Capabilities)
	for _, c := range []capability.Capability{capability.Sideband, capability.Sideband64k, capability.ThinPack} {
		request.Capabilities.Delete(c)
	}
	if err := request.Capabilities.Set(capability.Shallow); err != nil {
		return nil, fail("INVALID_INPUT", "hôte Git incompatible", false)
	}
	hash := plumbing.NewHash(commit)
	request.Wants, request.Depth = []plumbing.Hash{hash}, packp.DepthCommits(1)
	response, err := session.UploadPack(ctx, request)
	if err != nil {
		return nil, gitError(ctx, err)
	}
	defer response.Close()
	if err := packfile.UpdateObjectStorage(store, response); err != nil {
		return nil, gitError(ctx, err)
	}
	c, err := object.GetCommit(store, hash)
	if err != nil {
		return nil, fail("INVALID_INPUT", "commit absent de la réponse de l'hôte Git", false)
	}
	if s.tree, err = c.Tree(); err != nil {
		return nil, fail("INVALID_INPUT", "arborescence Git incomplète", false)
	}
	return s, nil
}

func (h *Host) gitAuth() transport.AuthMethod {
	if h.Anonymous() {
		return nil
	}
	return &githttp.BasicAuth{Username: h.provider.gitUser(), Password: h.token.Reveal()}
}

func gitError(ctx context.Context, err error) error {
	var transportError net.Error // *url.Error compris
	var http *githttp.Err
	switch {
	case errors.Is(err, errTooLarge), errors.Is(err, syscall.EFBIG):
		return tooLarge()
	case context.Cause(ctx) != nil:
		return context.Cause(ctx)
	case errors.Is(err, transport.ErrAuthenticationRequired), errors.Is(err, transport.ErrAuthorizationFailed):
		return status(401)
	case errors.Is(err, transport.ErrRepositoryNotFound), errors.Is(err, transport.ErrEmptyRemoteRepository):
		return status(404)
	case errors.As(err, &http) && http.Response != nil:
		return status(http.Response.StatusCode)
	case errors.As(err, &transportError), errors.Is(err, syscall.ECONNRESET):
		return network(ctx, err)
	}
	// L'hôte a répondu, mais sans livrer ce commit : réessayer n'y changerait rien.
	return fail("INVALID_INPUT", "commit refusé ou réponse Git invalide", false)
}

// Content résume ce qui a été transmis, et surtout ce qui ne l'a pas été.
type Content struct {
	Paths    []string
	Warnings []string
}

// Inspector reçoit le contenu des petits fichiers qu'il demande, au passage.
type Inspector interface {
	Wants(name string) bool
	Inspect(name string, content []byte)
}

// maxInspected borne un fichier inspecté ; au-delà, il est transmis sans être lu.
const maxInspected = 1 << 20

func (c *Content) warn(w string) {
	if !slices.Contains(c.Warnings, w) {
		c.Warnings = append(c.Warnings, w)
	}
}

// WriteTar n'émet que des dossiers implicites et des fichiers ordinaires, en lisant directement les objets Git.
func (s *Snapshot) WriteTar(ctx context.Context, out io.Writer, inspector Inspector) (Content, error) {
	w := tar.NewWriter(out)
	var c Content
	left, entries := s.max, 0
	var walk func(tree *object.Tree, prefix string, depth int) error
	walk = func(tree *object.Tree, prefix string, depth int) error {
		for _, e := range tree.Entries {
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			// Dossiers et entrées ignorées comptent aussi : quelques objets Git suffisent à décrire des milliards de chemins vides.
			if entries++; entries > maxFiles {
				return tooLarge()
			}
			name := prefix + e.Name
			if e.Name == "" || e.Name == "." || e.Name == ".." || strings.EqualFold(e.Name, ".git") || strings.ContainsAny(e.Name, `/\`) ||
				!utf8.ValidString(e.Name) || strings.ContainsFunc(e.Name, unicode.IsControl) || len(name) > 1024 {
				c.warn("path_skipped")
				continue
			}
			switch e.Mode {
			case filemode.Dir:
				if depth >= maxDepth-1 {
					c.warn("path_skipped")
					continue
				}
				child, err := object.GetTree(s.store, e.Hash)
				if err != nil {
					return fail("INVALID_INPUT", "arborescence Git incomplète", false)
				}
				if err := walk(child, name+"/", depth+1); err != nil {
					return err
				}
			case filemode.Regular, filemode.Executable, filemode.Deprecated:
				if err := s.writeFile(w, name, e.Hash, &left, &c, inspector); err != nil {
					return err
				}
				c.Paths = append(c.Paths, name)
			case filemode.Symlink:
				c.warn("symlink_skipped")
			case filemode.Submodule:
				c.warn("submodule_skipped")
			default:
				c.warn("path_skipped")
			}
		}
		return nil
	}
	if err := walk(s.tree, "", 0); err != nil {
		return c, err
	}
	return c, w.Close()
}

func (s *Snapshot) writeFile(w *tar.Writer, name string, hash plumbing.Hash, left *int64, c *Content, inspector Inspector) error {
	blob, err := object.GetBlob(s.store, hash)
	if err != nil {
		return fail("INVALID_INPUT", "contenu Git incomplet", false)
	}
	if *left -= blob.Size; *left < 0 {
		return tooLarge()
	}
	r, err := blob.Reader()
	if err != nil {
		return fail("INVALID_INPUT", "contenu Git illisible", false)
	}
	defer r.Close()
	if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: blob.Size, Mode: 0o644, Format: tar.FormatPAX}); err != nil {
		return err
	}
	head := make([]byte, min(blob.Size, 64))
	if _, err := io.ReadFull(r, head); err != nil {
		return fail("INVALID_INPUT", "contenu Git illisible", false)
	}
	if strings.HasPrefix(string(head), "version https://git-lfs.github.com/spec/") {
		c.warn("lfs_content_skipped")
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	if blob.Size > maxInspected || !inspector.Wants(name) {
		_, err = io.Copy(w, r)
		return err
	}
	content := bytes.NewBuffer(head)
	if _, err = io.Copy(w, io.TeeReader(r, content)); err == nil {
		inspector.Inspect(name, content.Bytes())
	}
	return err
}
