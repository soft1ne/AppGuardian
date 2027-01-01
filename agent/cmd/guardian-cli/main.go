// guardian-cli vérifie localement la configuration et les missions, sans contacter le serveur.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/handlers"
	"github.com/soft1ne/appguardian/agent/internal/isolate"
	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/scan"
)

const usage = `usage :
  guardian-cli check-config --config FICHIER
  guardian-cli check-job    --config FICHIER mission.json   (décision locale, sans exécution)
  guardian-cli run-job      --config FICHIER mission.json   (handlers compilés dans ce binaire uniquement)`

func main() {
	isolate.Main(scan.Roles())
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "refus :", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("config", "/etc/guardian/agent.yaml", "configuration locale")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	conf, err := config.Load(*path, handlers.Development)
	if err != nil {
		return err
	}
	if args[0] == "check-config" {
		fmt.Println("configuration valide")
		return nil
	}
	if (args[0] != "check-job" && args[0] != "run-job") || flags.NArg() != 1 {
		return errors.New(usage)
	}
	raw, err := os.ReadFile(flags.Arg(0))
	if err != nil {
		return err
	}
	job, _, err := contracts.ParseJob(raw)
	if err != nil {
		return err
	}
	job, refused := policy.Apply(conf, job)
	if refused != nil {
		return refused
	}
	if args[0] == "check-job" {
		fmt.Println("mission acceptable par la politique locale")
		return nil
	}
	for _, h := range handlers.All(conf, nil) {
		if h.Type() != job.Type {
			continue
		}
		if err := h.Validate(job); err != nil {
			return err
		}
		if err := os.MkdirAll(conf.WorkDir, 0o700); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		result, err := h.Execute(ctx, job)
		if err != nil {
			return err
		}
		if outcome, ok := result.(executor.Outcome); ok {
			result = outcome.Result
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	return errors.New("aucun handler pour ce type dans ce binaire")
}
