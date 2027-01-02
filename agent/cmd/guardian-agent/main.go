// guardian-agent exécute les missions typées autorisées par sa configuration locale. Il n'écrit dans aucun dépôt.
package main

import (
	"github.com/soft1ne/appguardian/agent/internal/agentcmd"
	"github.com/soft1ne/appguardian/agent/internal/api"
	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/handlers"
	"github.com/soft1ne/appguardian/agent/internal/scan"
)

// version est fixée à la compilation (-ldflags -X main.version=…).
var version = "0.0.0-dev"

func main() {
	agentcmd.Program{
		Name: "guardian-agent", Version: version, DefaultConfig: "/etc/guardian/agent.yaml", Development: handlers.Development, Load: config.Load, Roles: handlers.Roles,
		Handlers: func(c config.Config, client *api.Client) []executor.Handler { return handlers.All(c, client) },
		Database: scan.InstalledDatabase,
	}.Main()
}
