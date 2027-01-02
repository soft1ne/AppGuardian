package source

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/soft1ne/appguardian/agent/internal/policy"
)

type gitLab struct{}

// gitLabReadOnly : droits sans effet.
var gitLabReadOnly = []string{"read_api", "read_repository", "read_user", "read_registry", "read_virtual_registry", "read_observability", "profile", "email", "openid", "self_rotate"}

type gitLabProject struct {
	ID            int64  `json:"id"`
	Path          string `json:"path_with_namespace"`
	DefaultBranch string `json:"default_branch"`
}

func (gitLab) base(host string) string               { return "https://" + host + "/api/v4" }
func (gitLab) authorize(h http.Header, token string) { h.Set("Private-Token", token) }
func (gitLab) gitUser() string                       { return "oauth2" }
func (gitLab) anonymous() bool                       { return false }

func (gitLab) project(ctx context.Context, h *Host, key string) (Project, error) {
	var p gitLabProject
	_, err := h.get(ctx, "/projects/"+url.PathEscape(key), "", &p)
	return Project(p), err
}

func (gitLab) commit(ctx context.Context, h *Host, p Project, kind, name string) (string, error) {
	var out struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	_, err := h.get(ctx, "/projects/"+ProjectKey(p)+"/repository/"+map[string]string{"heads": "branches", "tags": "tags"}[kind]+"/"+url.PathEscape(name), "", &out)
	return out.Commit.ID, err
}

func (gitLab) access(ctx context.Context, h *Host) (Access, error) {
	var t struct {
		Scopes    []string `json:"scopes"`
		ExpiresAt *string  `json:"expires_at"`
	}
	// Une version de GitLab sans cette route n'est pas une erreur.
	if _, err := h.get(ctx, "/personal_access_tokens/self", "", &t); err != nil && !absent(err) {
		return Access{}, err
	}
	var v struct {
		Version string `json:"version"`
	}
	// Un jeton sans droit de lire la version non plus.
	_, err := h.get(ctx, "/version", "", &v)
	if e := (*policy.Error)(nil); errors.As(err, &e) && !e.Retryable {
		err = nil
	}
	return Access{Scopes: t.Scopes, ExpiresAt: t.ExpiresAt, Write: writeAccess(t.Scopes, gitLabReadOnly), Version: v.Version}, err
}

func (gitLab) page(ctx context.Context, h *Host, group string, n int) ([]Project, error) {
	query := "/projects?archived=false&simple=true&order_by=id&sort=asc&per_page=" + strconv.Itoa(PageSize) + "&page=" + strconv.Itoa(n)
	var list []gitLabProject
	_, err := h.get(ctx, "/groups/"+url.PathEscape(group)+query+"&include_subgroups=true", "", &list)
	if absent(err) && !strings.Contains(group, "/") {
		_, err = h.get(ctx, "/users/"+url.PathEscape(group)+query, "", &list) // espace personnel
	}
	out := make([]Project, len(list))
	for i, p := range list {
		out[i] = Project(p)
	}
	return out, err
}

func (gitLab) branch(ctx context.Context, h *Host, p Project, name string) (Branch, error) {
	var b struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
		Protected *bool `json:"protected"`
	}
	_, err := h.get(ctx, "/projects/"+ProjectKey(p)+"/repository/branches/"+url.PathEscape(name), "", &b)
	return Branch{b.Commit.ID, b.Protected}, err
}

func (gitLab) request(ctx context.Context, h *Host, p Project, name string) (*Request, error) {
	var list []struct {
		Number      int64   `json:"iid"`
		State       string  `json:"state"`
		Draft       bool    `json:"draft"`
		Branch      string  `json:"source_branch"`
		Project     int64   `json:"source_project_id"`
		Commit      *string `json:"sha"`
		MergeCommit *string `json:"merge_commit_sha"`
		Squash      *string `json:"squash_commit_sha"`
		MergedAt    *string `json:"merged_at"`
	}
	if _, err := h.get(ctx, "/projects/"+ProjectKey(p)+"/merge_requests?state=all&order_by=created_at&sort=desc&per_page=20&source_branch="+url.QueryEscape(name), "", &list); err != nil {
		return nil, err
	}
	for _, r := range list {
		if r.Branch != name || r.Project != p.ID {
			continue // une branche de même nom dans une copie du dépôt n'est pas la nôtre
		}
		state := map[string]string{"opened": "open", "locked": "open", "merged": "merged", "closed": "closed"}[r.State]
		out := &Request{Number: r.Number, State: state, Draft: r.Draft, Commit: r.Commit}
		if state == "merged" {
			if out.MergeCommit = r.MergeCommit; out.MergeCommit == nil {
				out.MergeCommit = r.Squash
			}
			out.MergedAt = r.MergedAt
		}
		return out, nil
	}
	return nil, nil
}
