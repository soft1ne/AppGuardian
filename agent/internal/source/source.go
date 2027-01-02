// Package source lit des dépôts Git en lecture seule et sans exécuter git (ADR-025, ADR-043).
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
	"os"
	"regexp"
	"slices"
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
	ID   int64
	Path string
	// DefaultBranch est vide pour un dépôt sans commit.
	DefaultBranch string
}

// Access décrit l'hôte et les droits du jeton. Scopes est nil si l'hôte ne sait pas répondre.
type Access struct {
	Scopes    []string
	ExpiresAt *string
	// Write vaut none, present ou unknown.
	Write   string
	Version string
}

// PageSize est la taille des pages de découverte.
const PageSize = 100

// provider porte tout ce qui distingue deux hôtes. Liste locale, erreurs, limites et lecture Git sont communes (Host).
type provider interface {
	base(host string) string
	authorize(h http.Header, token string)
	gitUser() string
	anonymous() bool // des dépôts publics sont lisibles sans jeton
	project(ctx context.Context, h *Host, key string) (Project, error)
	commit(ctx context.Context, h *Host, p Project, kind, name string) (string, error)
	access(ctx context.Context, h *Host) (Access, error)
	page(ctx context.Context, h *Host, group string, n int) ([]Project, error)
}

var providers = map[string]provider{config.GitLab: gitLab{}, config.GitHub: gitHub{}}

// Host ne joint que l'hôte de la connexion locale.
type Host struct {
	conn     config.Connection
	token    contracts.Secret
	http     *http.Client
	provider provider
}

var (
	tokenFormat = regexp.MustCompile(`^[\x21-\x7e]{1,512}$`)
	commitID    = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	projectPath = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+$`)
)

func Open(conn config.Connection) (*Host, error) {
	kind, known := providers[conn.ProviderName()]
	if !known {
		return nil, fail("INVALID_INPUT", "fournisseur Git inconnu", false)
	}
	token := ""
	if conn.CredentialFile != "" {
		raw, err := os.ReadFile(conn.CredentialFile)
		if token = strings.TrimSpace(string(raw)); err != nil || !tokenFormat.MatchString(token) {
			return nil, fail("AUTH_INVALID", "identifiant local illisible", false)
		}
	} else if !kind.anonymous() {
		return nil, fail("AUTH_INVALID", "aucun identifiant local pour cette connexion", false)
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if conn.CAFile != "" {
		pem, err := os.ReadFile(conn.CAFile)
		conf.RootCAs = x509.NewCertPool()
		if err != nil || !conf.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fail("INVALID_INPUT", "ca_file de la connexion illisible", false)
		}
	}
	return &Host{conn: conn, provider: kind, token: contracts.Secret(token), http: &http.Client{
		// Suivre une redirection enverrait le jeton et la requête vers un hôte non autorisé.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig: conf, Proxy: nil,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 60 * time.Second, IdleConnTimeout: 30 * time.Second,
		},
	}}, nil
}

func (h *Host) Close() { h.http.CloseIdleConnections() }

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

// get lit une ressource JSON de l'API. Un out de type *string reçoit le texte brut.
func (h *Host) get(ctx context.Context, path, accept string, out any) (http.Header, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, 30*time.Second, fail("NETWORK_TIMEOUT", "hôte Git trop lent", true))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.provider.base(h.conn.Host)+path, nil)
	if err != nil {
		return nil, fail("INVALID_INPUT", "requête impossible", false)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.Header.Set("User-Agent", "guardian-agent")
	h.provider.authorize(req.Header, h.token.Reveal())
	resp, err := h.http.Do(req)
	if err != nil {
		return nil, network(ctx, err)
	}
	defer resp.Body.Close()
	// GitHub annonce une limite de débit par un 403 : ce n'est pas un jeton refusé.
	if resp.StatusCode == http.StatusForbidden && (resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "") {
		return nil, status(http.StatusTooManyRequests)
	}
	if err := status(resp.StatusCode); err != nil {
		return nil, err
	}
	body := io.LimitReader(resp.Body, 8<<20)
	if text, ok := out.(*string); ok {
		raw, err := io.ReadAll(body)
		if err != nil {
			return nil, network(ctx, err)
		}
		*text = strings.TrimSpace(string(raw))
		return resp.Header, nil
	}
	if err := json.NewDecoder(body).Decode(out); err != nil {
		return nil, fail("INVALID_INPUT", "réponse illisible de l'hôte Git", false)
	}
	return resp.Header, nil
}

func (p Project) valid() bool {
	return p.ID > 0 && len(p.Path) <= 255 && projectPath.MatchString(p.Path) && !strings.Contains(p.Path, "..")
}

// Project résout une clé puis applique la liste locale au nom rendu par l'hôte : un projet renommé ou déplacé
// hors de la liste est refusé, même si l'ancienne clé était autorisée.
func (h *Host) Project(ctx context.Context, key string) (Project, error) {
	p, err := h.provider.project(ctx, h, key)
	if err != nil {
		return Project{}, err
	}
	if !p.valid() {
		return Project{}, fail("INVALID_INPUT", "réponse illisible de l'hôte Git", false)
	}
	if !h.conn.Allows(p.ID, p.Path) {
		return Project{}, fail("TARGET_FORBIDDEN", "dépôt hors de la liste locale autorisée", false)
	}
	return p, nil
}

// Commit résout refs/heads/… ou refs/tags/… en identifiant immuable.
func (h *Host) Commit(ctx context.Context, p Project, ref string) (string, error) {
	rest, ok := strings.CutPrefix(ref, "refs/")
	kind, name, _ := strings.Cut(rest, "/")
	if !ok || (kind != "heads" && kind != "tags") || name == "" {
		return "", fail("INVALID_INPUT", "référence non prise en charge", false)
	}
	id, err := h.provider.commit(ctx, h, p, kind, name)
	if err == nil && !commitID.MatchString(id) {
		err = fail("INVALID_INPUT", "réponse illisible de l'hôte Git", false)
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// Access interroge l'hôte sur lui-même et sur le jeton.
func (h *Host) Access(ctx context.Context) (Access, error) { return h.provider.access(ctx, h) }

// Anonymous indique une connexion sans jeton, donc limitée aux dépôts publics.
func (h *Host) Anonymous() bool { return h.token.Reveal() == "" }

// Discover liste les dépôts d'un motif « groupe/** » de la liste locale, au plus limit. Les pages sont demandées par leur numéro :
// une adresse fournie par l'hôte n'est jamais suivie. complete vaut false si la liste a été coupée.
func (h *Host) Discover(ctx context.Context, pattern string, limit int) (found []Project, complete bool, err error) {
	const maxPages = 20
	group := strings.TrimSuffix(pattern, "/**")
	for n := 1; n <= maxPages; n++ {
		page, err := h.provider.page(ctx, h, group, n)
		if err != nil {
			return found, false, err
		}
		for _, p := range page {
			if !p.valid() || !strings.HasPrefix(strings.ToLower(p.Path), strings.ToLower(group)+"/") || !h.conn.Allows(p.ID, p.Path) {
				continue
			}
			if len(found) == limit {
				return found, false, nil
			}
			found = append(found, p)
		}
		if len(page) < PageSize {
			return found, true, nil
		}
	}
	return found, false, nil
}

// absent reconnaît une ressource que l'hôte ne connaît pas ou ne montre pas.
func absent(err error) bool {
	var e *policy.Error
	return errors.As(err, &e) && e.Code == "INVALID_INPUT"
}

// writeAccess classe des droits : tout droit inconnu est considéré comme une écriture possible.
func writeAccess(scopes, readOnly []string) string {
	switch {
	case scopes == nil:
		return "unknown"
	case slices.ContainsFunc(scopes, func(s string) bool { return !slices.Contains(readOnly, s) }):
		return "present"
	}
	return "none"
}
