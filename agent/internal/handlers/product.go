package handlers

import (
	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/scan"
)

// product : sans lanceur configuré, l'agent n'annonce pas savoir analyser.
func product(c config.Config, up scan.Uploader) []executor.Handler {
	if c.Sandbox.Socket == "" {
		return nil
	}
	return []executor.Handler{scan.Repository{Config: c, Upload: up}}
}
