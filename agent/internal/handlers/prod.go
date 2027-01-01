//go:build !devhandlers

// Package handlers liste les missions que ce binaire sait exécuter.
package handlers

import "github.com/soft1ne/appguardian/agent/internal/executor"

// Development distingue le binaire de développement (ADR-020).
const Development = false

// All est vide jusqu'aux handlers P0 de la phase 3.
func All() []executor.Handler { return nil }
