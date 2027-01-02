// guardian-agent exécute les missions typées autorisées par sa configuration locale.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/api"
	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/handlers"
	"github.com/soft1ne/appguardian/agent/internal/identity"
	"github.com/soft1ne/appguardian/agent/internal/isolate"
	"github.com/soft1ne/appguardian/agent/internal/scan"
)

// version est fixée à la compilation (-ldflags -X main.version=…).
var version = "0.0.0-dev"

const usage = `usage :
  guardian-agent enroll --config FICHIER    (jeton d'enrôlement lu sur l'entrée standard)
  guardian-agent run    --config FICHIER
  guardian-agent version`

func main() {
	isolate.Main(scan.Roles())
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "erreur :", err)
		if errors.Is(err, executor.ErrUnauthorized) {
			os.Exit(77) // EX_NOPERM : un simple redémarrage ne suffira pas
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	if args[0] == "version" {
		fmt.Println(version)
		return nil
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
	client, err := api.New(conf, handlers.Development)
	if err != nil {
		return err
	}
	store := identity.Store{Path: conf.TokenFile}
	if err := store.CheckWritable(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("agent", conf.AgentName, "version", version)

	switch args[0] {
	case "enroll":
		return enroll(ctx, client, store, conf)
	case "run":
		token, err := store.Load()
		if err != nil {
			return fmt.Errorf("jeton de l'agent : %w", err)
		}
		client.SetToken(token)
		if err := scan.Clean(conf.WorkDir); err != nil {
			return fmt.Errorf("espace de travail : %w", err)
		}
		if handlers.Development {
			log.Warn("binaire de DÉVELOPPEMENT : ne pas utiliser en production")
		}
		log.Info("agent démarré", "serveur", conf.ServerURL)
		a := &executor.Agent{Config: conf, API: client, Store: store, Handlers: handlers.All(conf, client), Version: version, Log: log, Database: scan.InstalledDatabase(conf)}
		return a.Run(ctx)
	}
	return errors.New(usage)
}

func enroll(ctx context.Context, client *api.Client, store identity.Store, conf config.Config) error {
	if store.Exists() {
		return errors.New("un jeton existe déjà : révoquez l'ancien agent puis supprimez le fichier avant un nouvel enrôlement")
	}
	line, err := bufio.NewReader(io.LimitReader(os.Stdin, 1024)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var capabilities []string
	for _, h := range handlers.All(conf, client) {
		capabilities = append(capabilities, h.Capabilities()...)
	}
	slices.Sort(capabilities)
	capabilities = slices.Compact(capabilities) // le contrat exige des valeurs uniques
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Pas de nouvel essai automatique : le jeton est à usage unique.
	out, err := client.Enroll(ctx, contracts.Secret(strings.TrimSpace(line)), conf.AgentName, version, capabilities)
	if err != nil {
		return err
	}
	if err := store.Save(out.Token); err != nil {
		return fmt.Errorf("agent %s créé mais jeton non enregistré, révoquez-le : %w", out.AgentID, err)
	}
	fmt.Println("agent enregistré :", out.AgentID)
	return nil
}
