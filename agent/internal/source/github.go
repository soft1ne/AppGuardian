package source

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type gitHub struct{}

// gitHubReadOnly : droits sans effet d'un jeton classique. « repo » et « public_repo » permettent d'écrire.
var gitHubReadOnly = []string{"read:org", "read:user", "user:email", "read:project", "read:packages", "read:public_key", "read:gpg_key", "read:repo_hook", "read:enterprise", "read:audit_log"}

type gitHubRepository struct {
	ID            int64  `json:"id"`
	Path          string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
}

// base : github.com est le seul hôte dont l'API vit ailleurs ; cette adresse est fixée ici, jamais reçue.
func (gitHub) base(host string) string {
	if host == "github.com" {
		return "https://api.github.com"
	}
	return "https://" + host + "/api/v3"
}

func (gitHub) authorize(h http.Header, token string) {
	h.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
}
func (gitHub) gitUser() string { return "x-access-token" }
func (gitHub) anonymous() bool { return true }

func (gitHub) project(ctx context.Context, h *Host, key string) (Project, error) {
	path := "/repositories/" + key
	if owner, name, named := strings.Cut(key, "/"); named {
		path = "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name)
	}
	var p gitHubRepository
	_, err := h.get(ctx, path, "application/vnd.github+json", &p)
	return Project(p), err
}

func (gitHub) commit(ctx context.Context, h *Host, p Project, kind, name string) (string, error) {
	// Cette forme ne rend que l'identifiant, et suit une étiquette annotée jusqu'à son commit.
	var id string
	_, err := h.get(ctx, "/repos/"+p.Path+"/commits/"+kind+"/"+url.PathEscape(name), "application/vnd.github.sha", &id)
	return id, err
}

func (gitHub) access(ctx context.Context, h *Host) (Access, error) {
	var ignored struct{}
	header, err := h.get(ctx, "/rate_limit", "application/vnd.github+json", &ignored) // ne consomme aucun quota
	if err != nil {
		return Access{}, err
	}
	a := Access{Version: header.Get("X-GitHub-Enterprise-Version"), Write: "none", Scopes: []string{}}
	if h.Anonymous() {
		return a, nil
	}
	if h.permissions != nil { // GitHub App : les droits du jeton sont connus exactement
		a.Scopes, a.Write, a.ExpiresAt = h.permissions, "none", nil
		if slices.ContainsFunc(h.permissions, func(s string) bool { return !strings.HasSuffix(s, ":read") }) {
			a.Write = "present"
		}
		return a, nil
	}
	// Seul un jeton classique déclare ses droits. L'en-tête est absent ou vide pour un jeton à droits fins ou d'application :
	// GitHub ne dit alors pas ce que le jeton permet, et l'agent non plus.
	a.Scopes = nil
	for s := range strings.SplitSeq(header.Get("X-OAuth-Scopes"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			a.Scopes = append(a.Scopes, s)
		}
	}
	a.Write = writeAccess(a.Scopes, gitHubReadOnly)
	if day, _, _ := strings.Cut(header.Get("GitHub-Authentication-Token-Expiration"), " "); day != "" {
		if _, err := time.Parse(time.DateOnly, day); err == nil {
			a.ExpiresAt = &day
		}
	}
	return a, nil
}

func (gitHub) page(ctx context.Context, h *Host, group string, n int) ([]Project, error) {
	path := "/user/repos?sort=full_name"
	if h.Anonymous() {
		path = "/users/" + url.PathEscape(group) + "/repos?sort=full_name" // valable aussi pour une organisation
	}
	var list []gitHubRepository
	_, err := h.get(ctx, path+"&per_page="+strconv.Itoa(PageSize)+"&page="+strconv.Itoa(n), "application/vnd.github+json", &list)
	out := make([]Project, len(list))
	for i, p := range list {
		out[i] = Project(p)
	}
	return out, err
}

func (gitHub) branch(ctx context.Context, h *Host, p Project, name string) (Branch, error) {
	var b struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
		Protected *bool `json:"protected"`
	}
	if _, err := h.get(ctx, "/repos/"+p.Path+"/branches/"+url.PathEscape(name), "application/vnd.github+json", &b); err != nil {
		return Branch{}, err
	}
	out := Branch{b.Commit.SHA, b.Protected}
	if out.Protected != nil && !*out.Protected {
		// Les « rulesets » protègent aussi, sans changer ce champ. Seules comptent les règles qui empêchent une écriture directe.
		var rules []struct {
			Type string `json:"type"`
		}
		_, err := h.get(ctx, "/repos/"+p.Path+"/rules/branches/"+url.PathEscape(name), "application/vnd.github+json", &rules)
		switch {
		case err != nil && !absent(err) && !denied(err):
			return Branch{}, err
		case err == nil && slices.ContainsFunc(rules, func(r struct {
			Type string `json:"type"`
		}) bool {
			return r.Type == "pull_request" || r.Type == "update"
		}):
			yes := true
			out.Protected = &yes
		}
	}
	return out, nil
}

func (gitHub) request(ctx context.Context, h *Host, p Project, name string) (*Request, error) {
	owner, _, _ := strings.Cut(p.Path, "/")
	var list []struct {
		Number      int64   `json:"number"`
		State       string  `json:"state"`
		Draft       bool    `json:"draft"`
		MergedAt    *string `json:"merged_at"`
		MergeCommit *string `json:"merge_commit_sha"`
		Head        struct {
			SHA  *string `json:"sha"`
			Ref  string  `json:"ref"`
			Repo *struct {
				ID int64 `json:"id"`
			} `json:"repo"`
		} `json:"head"`
	}
	if _, err := h.get(ctx, "/repos/"+p.Path+"/pulls?state=all&sort=created&direction=desc&per_page=20&head="+url.QueryEscape(owner+":"+name), "application/vnd.github+json", &list); err != nil {
		return nil, err
	}
	for _, r := range list {
		if r.Head.Ref != name || r.Head.Repo == nil || r.Head.Repo.ID != p.ID {
			continue
		}
		out := &Request{Number: r.Number, State: r.State, Draft: r.Draft, Commit: r.Head.SHA}
		if r.MergedAt != nil { // avant la fusion, merge_commit_sha n'est qu'un essai de GitHub
			out.State, out.MergedAt, out.MergeCommit = "merged", r.MergedAt, r.MergeCommit
		}
		return out, nil
	}
	return nil, nil
}
