//go:build github

package source

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/soft1ne/appguardian/agent/internal/config"
)

// Qualification sur le vrai github.com, en lecture seule. GITHUB_REPOSITORY=proprietaire/depot ; GITHUB_TOKEN_FILE facultatif
// (dépôt public sinon) ; GITHUB_CA facultatif. Voir docs/runbooks/github.md.
func TestRealGitHub(t *testing.T) {
	ctx, repository := context.Background(), os.Getenv("GITHUB_REPOSITORY")
	if repository == "" {
		t.Fatal("GITHUB_REPOSITORY absent")
	}
	owner, _, _ := strings.Cut(repository, "/")
	h, err := Open(config.Connection{Kind: config.Git, Provider: config.GitHub, Host: "github.com", Projects: []string{owner + "/**"}, CredentialFile: os.Getenv("GITHUB_TOKEN_FILE"), CAFile: os.Getenv("GITHUB_CA")})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	// L'agent n'utilise jamais de mandataire ; ce poste d'essai peut en imposer un.
	h.http.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
	a, err := h.Access(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("sans jeton : %v ; droits déclarés : %v ; écriture : %s", h.Anonymous(), a.Scopes, a.Write)
	p, err := h.Project(ctx, repository)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("lecture par identifiant stable", func(t *testing.T) {
		if same, err := h.Project(ctx, ProjectKey(p)); err != nil || same != p {
			t.Error(same, err)
		}
	})
	refs := []string{"refs/heads/" + p.DefaultBranch}
	if extra := os.Getenv("GITHUB_REFS"); extra != "" {
		refs = append(refs, strings.Split(extra, ",")...)
	}
	for _, ref := range refs {
		commit, err := h.Commit(ctx, p, ref)
		if err != nil {
			t.Error(ref, err)
			continue
		}
		s, err := h.Fetch(ctx, p, commit, t.TempDir(), 512<<20)
		if err != nil {
			t.Error(ref, err)
			continue
		}
		content, err := s.WriteTar(ctx, io.Discard, nobody{})
		s.Close()
		if err != nil || len(content.Paths) == 0 {
			t.Error(ref, err)
		}
		t.Logf("%s : %s, %d fichiers", ref, commit, len(content.Paths))
	}
	if _, err := h.Commit(ctx, p, "refs/heads/appguardian-absente"); errorCode(err) != "INVALID_INPUT" {
		t.Error("branche absente", err)
	}
	if _, err := h.Fetch(ctx, p, strings.Repeat("7", 40), t.TempDir(), 1<<20); errorCode(err) != "INVALID_INPUT" {
		t.Error("commit absent", err)
	}
	t.Run("découverte", func(t *testing.T) {
		found, complete, err := h.Discover(ctx, owner+"/**", 200)
		if t.Logf("%d dépôts, liste entière : %v", len(found), complete); err != nil || len(found) == 0 {
			t.Error(err)
		}
	})
}
