// guardian-publisher propose des changements approuvés dans les dépôts nommés par sa configuration locale (ADR-036).
// Programme, compte, jeton et pool séparés de l'agent d'analyse. Il ne fusionne et ne déploie jamais.
package main

import (
	"context"

	"github.com/soft1ne/appguardian/agent/internal/agentcmd"
	"github.com/soft1ne/appguardian/agent/internal/api"
	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/handlers"
	"github.com/soft1ne/appguardian/agent/internal/publish"
)

var version = "0.0.0-dev"

func main() {
	agentcmd.Program{
		Name: "guardian-publisher", Version: version, DefaultConfig: "/etc/guardian/publisher.yaml", Development: handlers.Development, Load: config.LoadPublisher, Roles: publish.Roles,
		Handlers: func(c config.Config, client *api.Client) []executor.Handler {
			return []executor.Handler{publish.Handler{Config: c, Store: client, Renew: client.Renew}}
		},
		Database: func(config.Config) func(context.Context) api.Database { return nil },
	}.Main()
}
