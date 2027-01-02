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
	"time"

	"github.com/soft1ne/appguardian/agent/internal/sandbox/launcher"
)

var version = "0.0.0-dev"

const usage = `usage :
  guardian-sandbox serve --config FICHIER
  guardian-sandbox check --config FICHIER   (vérifie les outils et le confinement, puis sort)
  guardian-sandbox resolve-serve|resolve-check --config FICHIER   (résolveur de dépendances, service distinct)
  guardian-sandbox runtime-sum DOSSIER   (empreinte d'un environnement du résolveur)
  guardian-sandbox install-bundle --config FICHIER --keys FICHIER --archive FICHIER   (remplace la base de vulnérabilités)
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
	case "resolve": // interne : exécuté dans la sandbox de résolution
		return launcher.RunResolution(os.Stdout)
	case "runtime-sum":
		if len(args) != 2 {
			return errors.New(usage)
		}
		sum, err := launcher.TreeSum(args[1])
		fmt.Println(sum)
		return err
	case "serve", "check", "install-bundle", "resolve-serve", "resolve-check":
	default:
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("config", "/etc/guardian/sandbox.yaml", "configuration locale")
	keys := flags.String("keys", "/etc/guardian/bundle-keys.json", "clés publiques approuvées (install-bundle)")
	archive := flags.String("archive", "", "bundle signé (install-bundle)")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if args[0] == "resolve-serve" || args[0] == "resolve-check" {
		return resolver(*path, args[0] == "resolve-check")
	}
	conf, err := launcher.LoadConfig(*path)
	if err != nil {
		return err
	}
	if args[0] == "install-bundle" {
		m, err := launcher.InstallBundle(conf, *archive, *keys, time.Now())
		if err != nil {
			return fmt.Errorf("%w (la base en place est inchangée)", err)
		}
		fmt.Printf("base installée : %s, séquence %d\n", m.BundleID, m.Sequence)
		return nil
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

func resolver(path string, check bool) error {
	conf, err := launcher.LoadResolverConfig(path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("version", version)
	r, err := launcher.NewResolver(ctx, conf, log)
	if err != nil {
		return err
	}
	log.Info("environnements et confinement vérifiés", "exceptions", conf.RelayExceptionSocket != "")
	if check {
		return nil
	}
	return r.Serve(ctx)
}
