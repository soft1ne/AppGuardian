// Package sandbox est l'interface entre l'agent et le lanceur de scanners (ADR-013, ADR-024).
// L'agent choisit un profil et envoie un flux tar. Il ne peut transmettre ni commande, ni chemin, ni image, ni option.
package sandbox

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Profils connus. Chacun fixe les outils, leurs options et ce que l'archive peut contenir.
const (
	SourceStandard = "source-standard-v1"
	// SBOMRescan lit une seule SBOM, déjà réduite par l'agent, sous le nom SBOMFile.
	SBOMRescan = "sbom-rescan-v1"
	SBOMFile   = "sbom.cdx.json"
	// MaxSBOM dépasse la taille admise à l'import : les formes de nom ajoutées agrandissent le document.
	MaxSBOM = 64 << 20
)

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
	Report  []byte `json:"-"`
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

// Scan envoie l'archive et rend le flux de rapports, à lire avec ReadResult. L'annulation de ctx tue les scanners.
func (c *Client) Scan(ctx context.Context, profile string, archive io.Reader) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://sandbox/v1/scans/"+profile, archive)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-tar")
	resp, err := c.http.Do(req)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		return nil, fmt.Errorf("%w : %w", ErrUnavailable, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.Body, nil
	case http.StatusUnprocessableEntity:
		err = ErrInput
	default:
		err = fmt.Errorf("%w : HTTP %d", ErrUnavailable, resp.StatusCode)
	}
	_ = resp.Body.Close()
	return nil, err
}

// Database rend la base installée, ou nil s'il n'y en a pas.
func (c *Client) Database(ctx context.Context) (*Database, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://sandbox/v1/database", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w : %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	var d Database
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&d) != nil || d.ID == "" {
		return nil, errStream
	}
	return &d, nil
}

// Summary est la dernière entrée du flux ; sans elle, la réponse est tronquée.
const Summary = "result.json"

var errStream = errors.New("réponse du lanceur incomplète ou invalide")

// ReadResult lit le flux et n'accepte que les rapports annoncés par le sommaire.
func ReadResult(r io.Reader, profile string) (Result, error) {
	t := tar.NewReader(io.LimitReader(r, 4*MaxReport))
	reports := map[string][]byte{}
	for {
		h, err := t.Next()
		if err != nil || h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > MaxReport || len(reports) > 8 {
			return Result{}, errStream
		}
		raw := make([]byte, h.Size)
		if _, err := io.ReadFull(t, raw); err != nil {
			return Result{}, errStream
		}
		if h.Name != Summary {
			if reports[h.Name] != nil {
				return Result{}, errStream
			}
			reports[h.Name] = raw
			continue
		}
		var out Result
		if json.Unmarshal(raw, &out) != nil || out.Profile != profile {
			return Result{}, errStream
		}
		for i, tool := range out.Tools {
			if report, sent := reports[tool.Name+".json"]; sent != (tool.Status == OK) {
				return Result{}, errStream
			} else if sent {
				out.Tools[i].Report = report
				delete(reports, tool.Name+".json")
			}
		}
		if len(reports) > 0 {
			return Result{}, errStream
		}
		return out, nil
	}
}
