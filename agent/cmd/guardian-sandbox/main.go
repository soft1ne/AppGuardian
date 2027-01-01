// guardian-sandbox exécute les scanners sous gVisor pour l'agent de la même zone (ADR-024). Service de l'hôte, lancé en root.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/soft1ne/appguardian/agent/internal/sandbox/launcher"
)

var version = "0.0.0-dev"

const usage = `usage :
  guardian-sandbox serve --config FICHIER
  guardian-sandbox check --config FICHIER   (vérifie les outils et le confinement, puis sort)
  guardian-sandbox version`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "erreur :", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "version":
		fmt.Println(version)
		return nil
	case "probe": // interne : exécuté dans la sandbox
		return launcher.RunProbe(os.Stdout, args[1:])
	case "serve", "check":
	default:
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("config", "/etc/guardian/sandbox.yaml", "configuration locale")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	conf, err := launcher.LoadConfig(*path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("version", version)
	l, err := launcher.New(ctx, conf, log)
	if err != nil {
		return err
	}
	log.Info("outils et confinement vérifiés")
	if args[0] == "check" {
		return nil
	}
	return l.Serve(ctx)
}
