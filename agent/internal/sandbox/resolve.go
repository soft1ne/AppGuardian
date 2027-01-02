package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Resolution est tout ce que le résolveur reçoit : deux fichiers et un changement de version. Aucune commande, aucune option, aucune adresse.
type Resolution struct {
	Ecosystem   string `json:"ecosystem"`
	Package     string `json:"package"`
	Version     string `json:"version"`
	Direct      bool   `json:"direct"`
	AllowRecent bool   `json:"allow_recent"`
	PHP         string `json:"php"`
	Manifest    []byte `json:"manifest"`
	Lock        []byte `json:"lock"`
}

// Resolved : State vaut Solved, ou le motif pour lequel aucun verrou n'a été produit. Lock n'est pas digne de confiance.
type Resolved struct {
	State string `json:"state"`
	Lock  []byte `json:"lock,omitempty"`
}

const (
	Solved       = "solved"
	Unresolvable = "unresolvable"
	// MaxDependencyFile borne un manifeste ou un verrou.
	MaxDependencyFile = 16 << 20
)

// Resolve demande un verrou. Une erreur signifie que le résolveur n'a pas pu travailler, pas que la correction est impossible.
func (c *Client) Resolve(ctx context.Context, r Resolution) (Resolved, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return Resolved{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://sandbox/v1/resolutions", bytes.NewReader(raw))
	if err != nil {
		return Resolved{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return Resolved{}, cause
		}
		return Resolved{}, fmt.Errorf("%w : %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	var out Resolved
	switch {
	case resp.StatusCode == http.StatusUnprocessableEntity:
		return out, ErrInput
	case resp.StatusCode != http.StatusOK:
		return out, fmt.Errorf("%w : HTTP %d", ErrUnavailable, resp.StatusCode)
	case json.NewDecoder(io.LimitReader(resp.Body, 2*MaxDependencyFile)).Decode(&out) != nil || out.State == "" || (out.State == Solved) != (len(out.Lock) > 0):
		return Resolved{}, errStream
	}
	return out, nil
}
