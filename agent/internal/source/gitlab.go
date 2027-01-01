// Package source lit des dépôts GitLab en lecture seule et sans exécuter git (ADR-025).
package source

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/policy"
)

func fail(code, detail string, retryable bool) error {
	return &policy.Error{Code: code, Detail: detail, Retryable: retryable}
}

// Project est un dépôt tel que l'hôte le désigne.
type Project struct {
	ID   int64  `json:"id"`
	Path string `json:"path_with_namespace"`
	// DefaultBranch est vide pour un dépôt sans commit.
	DefaultBranch string `json:"default_branch"`
}

// GitLab ne joint que l'hôte de la connexion locale.
type GitLab struct {
	conn  config.Connection
	token contracts.Secret
	http  *http.Client
}

var (
	tokenFormat = regexp.MustCompile(`^[\x21-\x7e]{1,512}$`)
	commitID    = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	projectPath = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+$`)
)

func NewGitLab(conn config.Connection) (*GitLab, error) {
	if conn.CredentialFile == "" {
		return nil, fail("AUTH_INVALID", "aucun identifiant local pour cette connexion", false)
	}
	raw, err := os.ReadFile(conn.CredentialFile)
	token := strings.TrimSpace(string(raw))
	if err != nil || !tokenFormat.MatchString(token) {
		return nil, fail("AUTH_INVALID", "identifiant local illisible", false)
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if conn.CAFile != "" {
		pem, err := os.ReadFile(conn.CAFile)
		conf.RootCAs = x509.NewCertPool()
		if err != nil || !conf.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fail("INVALID_INPUT", "ca_file de la connexion illisible", false)
		}
	}
	return &GitLab{conn: conn, token: contracts.Secret(token), http: &http.Client{
		// Suivre une redirection enverrait le jeton et la requête vers un hôte non autorisé.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig: conf, Proxy: nil,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 60 * time.Second, IdleConnTimeout: 30 * time.Second,
		},
	}}, nil
}

func (g *GitLab) Close() { g.http.CloseIdleConnections() }

// status classe une réponse sans jamais en recopier le contenu.
func status(code int) error {
	switch {
	case code >= 200 && code < 300:
		return nil
	case code == http.StatusUnauthorized, code == http.StatusForbidden:
		return fail("AUTH_INVALID", "jeton refusé ou droits insuffisants sur l'hôte Git", false)
	case code == http.StatusNotFound:
		return fail("INVALID_INPUT", "projet ou référence introuvable avec ce jeton", false)
	case code == http.StatusTooManyRequests:
		return fail("UPSTREAM_429", "limite de débit de l'hôte Git atteinte", true)
	case code >= 500:
		return fail("UPSTREAM_5XX", "hôte Git en erreur", true)
	case code >= 300 && code < 400:
		return fail("TARGET_FORBIDDEN", "redirection refusée par l'agent", false)
	}
	return fail("INVALID_INPUT", "réponse inattendue de l'hôte Git", false)
}

// network préserve l'annulation de la mission ; toute autre panne de transport est temporaire.
func network(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return fail("AUTH_INVALID", "certificat de l'hôte Git non reconnu", false)
	}
	return fail("NETWORK_TIMEOUT", "hôte Git injoignable", true)
}

func (g *GitLab) get(ctx context.Context, path string, out any) error {
	ctx, cancel := context.WithTimeoutCause(ctx, 30*time.Second, fail("NETWORK_TIMEOUT", "hôte Git trop lent", true))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+g.conn.Host+"/api/v4"+path, nil)
	if err != nil {
		return fail("INVALID_INPUT", "requête impossible", false)
	}
	req.Header.Set("Private-Token", g.token.Reveal())
	resp, err := g.http.Do(req)
	if err != nil {
		return network(ctx, err)
	}
	defer resp.Body.Close()
	if err := status(resp.StatusCode); err != nil {
		return err
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		return fail("INVALID_INPUT", "réponse illisible de l'hôte Git", false)
	}
	return nil
}

// Project résout une clé puis applique la liste locale au nom rendu par l'hôte : un projet renommé ou déplacé
// hors de la liste est refusé, même si l'ancienne clé était autorisée.
func (g *GitLab) Project(ctx context.Context, key string) (Project, error) {
	var p Project
	if err := g.get(ctx, "/projects/"+url.PathEscape(key), &p); err != nil {
		return Project{}, err
	}
	if p.ID <= 0 || !projectPath.MatchString(p.Path) || strings.Contains(p.Path, "..") {
		return Project{}, fail("INVALID_INPUT", "réponse illisible de l'hôte Git", false)
	}
	if !g.conn.Allows(p.ID, p.Path) {
		return Project{}, fail("TARGET_FORBIDDEN", "dépôt hors de la liste locale autorisée", false)
	}
	return p, nil
}

// Commit résout refs/heads/… ou refs/tags/… en identifiant immuable.
func (g *GitLab) Commit(ctx context.Context, p Project, ref string) (string, error) {
	kind, name := "", ""
	if branch, ok := strings.CutPrefix(ref, "refs/heads/"); ok {
		kind, name = "branches", branch
	} else if tag, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
		kind, name = "tags", tag
	} else {
		return "", fail("INVALID_INPUT", "référence non prise en charge", false)
	}
	var out struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if err := g.get(ctx, "/projects/"+url.PathEscape(ProjectKey(p))+"/repository/"+kind+"/"+url.PathEscape(name), &out); err != nil {
		return "", err
	}
	if !commitID.MatchString(out.Commit.ID) {
		return "", fail("INVALID_INPUT", "réponse illisible de l'hôte Git", false)
	}
	return out.Commit.ID, nil
}

// Token décrit les droits du jeton. Scopes est nil si l'hôte ne sait pas répondre.
type Token struct {
	Scopes    []string `json:"scopes"`
	ExpiresAt *string  `json:"expires_at"`
}

// Token interroge l'hôte sur le jeton lui-même ; une version de GitLab sans cette route n'est pas une erreur.
func (g *GitLab) Token(ctx context.Context) (Token, error) {
	var t Token
	err := g.get(ctx, "/personal_access_tokens/self", &t)
	var e *policy.Error
	if errors.As(err, &e) && e.Code == "INVALID_INPUT" {
		return Token{}, nil
	}
	return t, err
}

// Version rend la version de l'hôte, vide si le jeton ne permet pas de la lire.
func (g *GitLab) Version(ctx context.Context) (string, error) {
	var v struct {
		Version string `json:"version"`
	}
	err := g.get(ctx, "/version", &v)
	var e *policy.Error
	if errors.As(err, &e) && !e.Retryable {
		return "", nil
	}
	return v.Version, err
}
