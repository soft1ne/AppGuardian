//go:build devhandlers

// Package handlers liste les missions que ce binaire sait exécuter.
package handlers

import (
	"context"
	"encoding/json"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/scan"
)

// Development distingue le binaire de développement (ADR-020).
const Development = true

func All(c config.Config, store scan.Storage) []executor.Handler {
	return append([]executor.Handler{ping{}}, product(c, store)...)
}

type ping struct{}

type pingParameters struct {
	Nonce       string `json:"nonce"`
	WorkSeconds int    `json:"work_seconds"`
}

func (ping) Type() string                 { return "diagnostic.ping" }
func (ping) Capabilities() []string       { return []string{"diagnostic.ping.v1"} }
func (ping) Validate(contracts.Job) error { return nil } // tout est déjà contrôlé par le schéma

func (ping) Execute(ctx context.Context, job contracts.Job) (any, error) {
	var p pingParameters
	if err := json.Unmarshal(job.Parameters, &p); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-time.After(time.Duration(p.WorkSeconds) * time.Second):
		return map[string]any{"schema_version": 1, "nonce": p.Nonce}, nil
	}
}
