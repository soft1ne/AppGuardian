//go:build !devhandlers

// Package handlers liste les missions que ce binaire sait exécuter.
package handlers

import (
	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/scan"
)

// Development distingue le binaire de développement (ADR-020).
const Development = false

func All(c config.Config, store scan.Storage) []executor.Handler { return product(c, store) }
