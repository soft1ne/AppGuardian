// Package agentcmd est la ligne de commande commune à guardian-agent et à guardian-publisher : même enrôlement, même bail, même boucle.
package agentcmd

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
	"github.com/soft1ne/appguardian/agent/internal/identity"
	"github.com/soft1ne/appguardian/agent/internal/isolate"
	"github.com/soft1ne/appguardian/agent/internal/scan"
)

// Program décrit ce qui distingue les deux programmes.
type Program struct {
	Name, Version, DefaultConfig string
	Development                  bool
	Load                         func(path string, development bool) (config.Config, error)
	Roles                        func() map[string]isolate.Role
	Handlers                     func(config.Config, *api.Client) []executor.Handler
	Database                     func(config.Config) func(context.Context) api.Database
}

// Main ne rend pas la main en cas d'erreur.
func (p Program) Main() {
	isolate.Main(p.Roles())
	if err := p.run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "erreur :", err)
		if errors.Is(err, executor.ErrUnauthorized) {
			os.Exit(77) // EX_NOPERM : un simple redémarrage ne suffira pas
		}
		os.Exit(1)
	}
}

func (p Program) run(args []string) error {
	usage := fmt.Errorf("usage :\n  %[1]s enroll --config FICHIER    (jeton d'enrôlement lu sur l'entrée standard)\n  %[1]s run    --config FICHIER\n  %[1]s version", p.Name)
	if len(args) == 0 {
		return usage
	}
	if args[0] == "version" {
		fmt.Println(p.Version)
		return nil
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("config", p.DefaultConfig, "configuration locale")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	conf, err := p.Load(*path, p.Development)
	if err != nil {
		return err
	}
	client, err := api.New(conf, p.Development)
	if err != nil {
		return err
	}
	store := identity.Store{Path: conf.TokenFile}
	if err := store.CheckWritable(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("agent", conf.AgentName, "version", p.Version)

	switch args[0] {
	case "enroll":
		return p.enroll(ctx, client, store, conf)
	case "run":
		token, err := store.Load()
		if err != nil {
			return fmt.Errorf("jeton de l'agent : %w", err)
		}
		client.SetToken(token)
		if err := scan.Clean(conf.WorkDir); err != nil {
			return fmt.Errorf("espace de travail : %w", err)
		}
		if p.Development {
			log.Warn("binaire de DÉVELOPPEMENT : ne pas utiliser en production")
		}
		log.Info("agent démarré", "serveur", conf.ServerURL)
		a := &executor.Agent{Config: conf, API: client, Store: store, Handlers: p.Handlers(conf, client), Version: p.Version, Log: log, Database: p.Database(conf)}
		return a.Run(ctx)
	}
	return usage
}

func (p Program) enroll(ctx context.Context, client *api.Client, store identity.Store, conf config.Config) error {
	if store.Exists() {
		return errors.New("un jeton existe déjà : révoquez l'ancien agent puis supprimez le fichier avant un nouvel enrôlement")
	}
	line, err := bufio.NewReader(io.LimitReader(os.Stdin, 1024)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var capabilities []string
	for _, h := range p.Handlers(conf, client) {
		capabilities = append(capabilities, h.Capabilities()...)
	}
	slices.Sort(capabilities)
	capabilities = slices.Compact(capabilities) // le contrat exige des valeurs uniques
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Pas de nouvel essai automatique : le jeton est à usage unique.
	out, err := client.Enroll(ctx, contracts.Secret(strings.TrimSpace(line)), conf.AgentName, p.Version, capabilities)
	if err != nil {
		return err
	}
	if err := store.Save(out.Token); err != nil {
		return fmt.Errorf("agent %s créé mais jeton non enregistré, révoquez-le : %w", out.AgentID, err)
	}
	fmt.Println("agent enregistré :", out.AgentID)
	return nil
}
