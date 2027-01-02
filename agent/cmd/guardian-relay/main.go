// guardian-relay est le seul composant du résolveur qui joint un registre de paquets (ADR-035). Service sans privilège.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/soft1ne/appguardian/agent/internal/relay"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "erreur :", err)
		os.Exit(1)
	}
}

func run() error {
	file := flag.String("config", "/etc/guardian/relay.yaml", "configuration locale")
	flag.Parse()
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	conf := relay.Defaults()
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&conf); err != nil {
		return fmt.Errorf("configuration illisible : %w", err)
	}
	if conf.Socket == "" {
		return errors.New("socket obligatoire")
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	r, err := relay.New(conf, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 2)
	for socket, waivers := range map[string]bool{conf.Socket: false, conf.ExceptionSocket: true} {
		if socket == "" {
			continue
		}
		if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(socket) // reste d'un arrêt brutal
		}
		l, err := net.Listen("unix", socket)
		if err != nil {
			return err
		}
		// Le dossier, réservé au lanceur, décide de l'accès ; la sandbox tourne sous un autre compte.
		if err := os.Chmod(socket, 0o666); err != nil { //nolint:gosec // voir ci-dessus
			return err
		}
		server := &http.Server{Handler: r.Handler(waivers), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
		defer server.Close()
		go func() { failed <- server.Serve(l) }()
	}
	log.Info("relais prêt", "delai", conf.MinAge.String(), "exceptions", conf.ExceptionSocket != "")
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}
