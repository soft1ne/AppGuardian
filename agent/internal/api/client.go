// Package api est le client HTTP du protocole agent. L'agent initie toutes les connexions.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
)

const (
	maxResponse    = 1 << 20
	requestTimeout = 15 * time.Second
)

var (
	agentToken  = regexp.MustCompile(`^agt_[A-Za-z0-9_-]{43,128}$`)
	uuid        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	problemCode = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)
)

// Problem est une réponse d'erreur du serveur (RFC 9457).
type Problem struct {
	Status int    `json:"-"`
	Code   string `json:"code"`
}

func (p *Problem) Error() string { return fmt.Sprintf("serveur : HTTP %d %s", p.Status, p.Code) }

// Transient indique qu'un nouvel essai identique peut réussir.
func Transient(err error) bool {
	var p *Problem
	return err != nil && (!errors.As(err, &p) || p.Status == 429 || p.Status >= 500)
}

func hasStatus(err error, status int) bool {
	var p *Problem
	return errors.As(err, &p) && p.Status == status
}

// Unauthorized : l'identité machine est révoquée ou expirée.
func Unauthorized(err error) bool { return hasStatus(err, 401) }

// LeaseState est l'état renvoyé par start et heartbeat.
type LeaseState struct {
	ServerTime      time.Time `json:"server_time"`
	LeaseExpiresAt  time.Time `json:"lease_expires_at"`
	HardDeadlineAt  time.Time `json:"hard_deadline_at"`
	CancelRequested bool      `json:"cancel_requested"`
}

type Enrolled struct {
	AgentID string           `json:"agent_id"`
	PoolID  string           `json:"pool_id"`
	Token   contracts.Secret `json:"token"`
}

type AgentState struct {
	ServerTime     time.Time `json:"server_time"`
	DesiredState   string    `json:"desired_state"`
	TokenExpiresAt time.Time `json:"token_expires_at"`
}

type Client struct {
	base  string
	http  *http.Client
	token atomic.Value
}

// New prépare le transport. development autorise http, sous réserve de la configuration.
func New(c config.Config, development bool) (*Client, error) {
	u, err := url.Parse(c.ServerURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && (!development || !c.AllowInsecureHTTP) {
		return nil, errors.New("https obligatoire")
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.TLS.CAFile != "" {
		pem, err := os.ReadFile(c.TLS.CAFile)
		if err != nil {
			return nil, err
		}
		// L'AC fournie remplace celles du système : seul ce serveur est digne de confiance.
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file ne contient aucun certificat")
		}
	}
	if c.TLS.ClientCertFile != "" {
		pair, err := tls.LoadX509KeyPair(c.TLS.ClientCertFile, c.TLS.ClientKeyFile)
		if err != nil {
			return nil, err
		}
		conf.Certificates = []tls.Certificate{pair}
	}
	return &Client{
		base: strings.TrimRight(c.ServerURL, "/") + "/api/v1/agents/",
		http: &http.Client{
			// Une redirection pourrait emporter le jeton vers un autre hôte.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				TLSClientConfig:       conf,
				Proxy:                 nil, // aucun proxy implicite issu de l'environnement
				DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   10 * time.Second,
				MaxIdleConns:          8,
				IdleConnTimeout:       60 * time.Second,
				ForceAttemptHTTP2:     true,
				ExpectContinueTimeout: time.Second,
			},
		},
	}, nil
}

func (c *Client) SetToken(t contracts.Secret) { c.token.Store(t) }

func (c *Client) post(ctx context.Context, path string, timeout time.Duration, body, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.send(ctx, http.MethodPost, path, timeout, http.Header{"Content-Type": {"application/json"}}, bytes.NewReader(raw), int64(len(raw)), out)
}

func (c *Client) send(ctx context.Context, method, path string, timeout time.Duration, headers http.Header, body io.Reader, size int64, out any) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header = headers
	req.Header.Set("Accept", "application/json")
	if t, ok := c.token.Load().(contracts.Secret); ok {
		req.Header.Set("Authorization", "Bearer "+t.Reveal())
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		p := &Problem{Status: resp.StatusCode}
		_ = json.Unmarshal(data, p)
		if !problemCode.MatchString(p.Code) {
			p.Code = "" // texte du serveur : jamais recopié tel quel dans les journaux
		}
		return p
	}
	if len(data) > maxResponse {
		return errors.New("réponse trop volumineuse")
	}
	if resp.StatusCode == http.StatusNoContent || out == nil {
		return nil
	}
	if target, ok := out.(*[]byte); ok {
		*target = data
		return nil
	}
	return json.Unmarshal(data, out)
}

func (c *Client) Enroll(ctx context.Context, enrollmentToken contracts.Secret, name, version string, capabilities []string) (out Enrolled, err error) {
	err = c.post(ctx, "enroll", requestTimeout, map[string]any{
		"enrollment_token": enrollmentToken.Reveal(), "name": name, "protocol_version": 1, "version": version, "capabilities": list(capabilities),
	}, &out)
	return out, err
}

func (c *Client) Rotate(ctx context.Context) (contracts.Secret, error) {
	var out struct {
		Token contracts.Secret `json:"token"`
	}
	err := c.post(ctx, "rotate-token", requestTimeout, struct{}{}, &out)
	if err == nil && !agentToken.MatchString(out.Token.Reveal()) {
		// Adopter ce jeton couperait l'agent ; l'ancien reste valable pendant le recouvrement.
		return "", errors.New("jeton de rotation invalide")
	}
	return out.Token, err
}

// Database est la base de vulnérabilités de la zone ; vide si aucune n'est installée ou si elle est illisible.
type Database struct {
	ID        string
	UpdatedAt time.Time
}

func (c *Client) Heartbeat(ctx context.Context, version string, capabilities []string, capacity int, active []string, database Database) (out AgentState, err error) {
	body := map[string]any{"version": version, "capabilities": list(capabilities), "capacity": capacity, "active_attempts": list(active)}
	if database.ID != "" {
		body["bundle_version"], body["knowledge_updated_at"] = database.ID, database.UpdatedAt.UTC().Format(time.RFC3339)
	}
	err = c.post(ctx, "heartbeat", requestTimeout, body, &out)
	return out, err
}

// Claim retourne l'enveloppe brute, ou nil si aucune mission n'est disponible.
func (c *Client) Claim(ctx context.Context, jobTypes, capabilities []string, wait time.Duration) (raw []byte, err error) {
	err = c.post(ctx, "jobs/claim", wait+requestTimeout, map[string]any{
		"capacity": 1, "job_types": jobTypes, "capabilities": list(capabilities), "supported_schema_versions": contracts.SchemaVersions(), "wait_seconds": int(wait.Seconds()),
	}, &raw)
	return raw, err
}

func (c *Client) Start(ctx context.Context, ref contracts.Ref) (out LeaseState, err error) {
	err = c.attempt(ctx, ref, "start", nil, &out)
	return out, err
}

func (c *Client) Renew(ctx context.Context, ref contracts.Ref, phase string) (out LeaseState, err error) {
	var extra map[string]any
	if phase != "" {
		extra = map[string]any{"phase": phase}
	}
	err = c.attempt(ctx, ref, "heartbeat", extra, &out)
	return out, err
}

func (c *Client) Complete(ctx context.Context, ref contracts.Ref, result any, artifactIDs []string) error {
	return c.attempt(ctx, ref, "complete", map[string]any{"result": result, "artifact_ids": list(artifactIDs)}, nil)
}

// Download écrit dans path un artefact d'entrée de la tentative. La taille et l'empreinte annoncées par la mission font foi.
func (c *Client) Download(ctx context.Context, ref contracts.Ref, artifactID, path, sum string, size int64) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var err error
	for attempt := range 4 {
		if err = c.download(ctx, ref, artifactID, path, sum, size); !Transient(err) || errors.Is(err, ErrContent) || attempt == 3 {
			break
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(time.Second << attempt):
		}
	}
	return err
}

// ErrContent : le fichier reçu n'est pas celui que la mission désigne.
var ErrContent = errors.New("contenu différent de celui annoncé")

func (c *Client) download(ctx context.Context, ref contracts.Ref, artifactID, path, sum string, size int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"jobs/"+ref.JobID+"/attempts/"+ref.AttemptID+"/inputs/"+artifactID, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Lease-Generation", strconv.Itoa(ref.Generation))
	req.Header.Set("X-Lease-Token", ref.LeaseToken.Reveal())
	if t, ok := c.token.Load().(contracts.Secret); ok {
		req.Header.Set("Authorization", "Bearer "+t.Reveal())
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &Problem{Status: resp.StatusCode}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, size+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != sum {
		return ErrContent
	}
	return nil
}

// Upload publie un fichier sans le charger en mémoire. Rejouer le même contenu sous la même clé rend le même identifiant.
func (c *Client) Upload(ctx context.Context, ref contracts.Ref, key, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return "", err
	}
	var out struct {
		ID string `json:"artifact_id"`
	}
	headers := http.Header{}
	headers.Set("Content-Type", "application/octet-stream")
	headers.Set("X-Content-SHA256", hex.EncodeToString(h.Sum(nil)))
	headers.Set("X-Content-Size", strconv.FormatInt(size, 10))
	headers.Set("X-Lease-Generation", strconv.Itoa(ref.Generation))
	headers.Set("X-Lease-Token", ref.LeaseToken.Reveal())
	for attempt := range 4 {
		// Une lecture par décalage : chaque essai repart du début sans partager de position.
		err = c.send(ctx, http.MethodPut, "jobs/"+ref.JobID+"/attempts/"+ref.AttemptID+"/artifacts/"+key, 2*time.Minute, headers, io.NewSectionReader(f, 0, size), size, &out)
		if !Transient(err) || attempt == 3 {
			break
		}
		select {
		case <-ctx.Done():
			return "", context.Cause(ctx)
		case <-time.After(time.Second << attempt):
		}
	}
	if err == nil && !uuid.MatchString(out.ID) {
		return "", errors.New("identifiant d'artefact invalide")
	}
	return out.ID, err
}

func (c *Client) Fail(ctx context.Context, ref contracts.Ref, code string, retryable bool, detail string) error {
	extra := map[string]any{"error_code": code, "retryable": retryable}
	if detail != "" {
		extra["safe_detail"] = detail
	}
	return c.attempt(ctx, ref, "fail", extra, nil)
}

func (c *Client) attempt(ctx context.Context, ref contracts.Ref, verb string, extra map[string]any, out any) error {
	body := map[string]any{"generation": ref.Generation, "lease_token": ref.LeaseToken.Reveal()}
	for k, v := range extra {
		body[k] = v
	}
	return c.post(ctx, "jobs/"+ref.JobID+"/attempts/"+ref.AttemptID+"/"+verb, requestTimeout, body, out)
}

func list(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
