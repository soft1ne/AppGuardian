// Package sandbox est l'interface entre l'agent et le lanceur de scanners (ADR-013, ADR-024).
// L'agent choisit un profil et envoie un flux tar. Il ne peut transmettre ni commande, ni chemin, ni image, ni option.
package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// SourceStandard est le seul profil connu.
const SourceStandard = "source-standard-v1"

// États d'un outil. Seul OK accompagne un rapport ; tout le reste est une absence de preuve.
const (
	OK          = "ok"
	Failed      = "failed"
	Timeout     = "timeout"
	OutputLimit = "output_limit"
	NoDatabase  = "no_database"
)

type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Status  string `json:"status"`
	Report  []byte `json:"report,omitempty"`
}

// Database décrit la base de vulnérabilités réellement montée.
type Database struct {
	ID        string    `json:"id"`
	UpdatedAt time.Time `json:"updated_at"`
	Stale     bool      `json:"stale"`
}

type Result struct {
	Profile  string    `json:"profile"`
	Database *Database `json:"database"`
	Tools    []Tool    `json:"tools"`
	Warnings []string  `json:"warnings"`
}

// MaxReport borne un rapport natif.
const MaxReport = 20 << 20

var (
	// ErrInput : le lanceur a refusé l'archive.
	ErrInput = errors.New("entrée refusée par le lanceur")
	// ErrUnavailable : pas de sandbox, donc pas d'analyse. Il n'existe aucun mode de repli.
	ErrUnavailable = errors.New("sandbox indisponible")
)

type Client struct{ http *http.Client }

func NewClient(socket string) *Client {
	return &Client{http: &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
		},
	}}}
}

// Scan envoie l'archive et attend les rapports. L'annulation de ctx tue les scanners.
func (c *Client) Scan(ctx context.Context, profile string, archive io.Reader) (Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://sandbox/v1/scans/"+profile, archive)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Content-Type", "application/x-tar")
	resp, err := c.http.Do(req)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return Result{}, cause
		}
		return Result{}, fmt.Errorf("%w : %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnprocessableEntity:
		return Result{}, ErrInput
	default:
		return Result{}, fmt.Errorf("%w : HTTP %d", ErrUnavailable, resp.StatusCode)
	}
	var out Result
	// Trois rapports en base64, plus l'enveloppe.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 5*MaxReport)).Decode(&out); err != nil {
		return Result{}, fmt.Errorf("%w : %w", ErrUnavailable, err)
	}
	if out.Profile != profile {
		return Result{}, ErrUnavailable
	}
	return out, nil
}
