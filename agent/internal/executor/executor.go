// Package executor fait tourner la boucle de l'agent : heartbeat, claim, exécution bornée, retour.
package executor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/api"
	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/lease"
	"github.com/soft1ne/appguardian/agent/internal/policy"
)

// Handler exécute un type de mission connu à la compilation.
type Handler interface {
	Type() string
	Capabilities() []string
	// Validate s'exécute avant start et ne doit avoir aucun effet.
	Validate(job contracts.Job) error
	Execute(ctx context.Context, job contracts.Job) (result any, err error)
}

// Outcome accompagne un résultat des artefacts déjà publiés par le handler.
type Outcome struct {
	Result      any
	ArtifactIDs []string
}

// API est la partie du client utilisée ici.
type API interface {
	SetToken(contracts.Secret)
	Rotate(context.Context) (contracts.Secret, error)
	Heartbeat(ctx context.Context, version string, capabilities []string, capacity int, active []string, database api.Database) (api.AgentState, error)
	Claim(ctx context.Context, jobTypes, capabilities []string, wait time.Duration) ([]byte, error)
	Start(context.Context, contracts.Ref) (api.LeaseState, error)
	Renew(ctx context.Context, ref contracts.Ref, phase string) (api.LeaseState, error)
	Complete(ctx context.Context, ref contracts.Ref, result any, artifactIDs []string) error
	Fail(ctx context.Context, ref contracts.Ref, code string, retryable bool, detail string) error
}

// TokenStore persiste le jeton renouvelé.
type TokenStore interface {
	Save(contracts.Secret) error
}

var (
	// ErrUnauthorized : l'identité machine n'est plus valide, il faut réenregistrer l'agent.
	ErrUnauthorized = errors.New("identité de l'agent refusée par le serveur")
	errShutdown     = errors.New("arrêt de l'agent")
)

const (
	pollWait        = 25 * time.Second
	beatInterval    = 30 * time.Second
	rotateBefore    = 10 * 24 * time.Hour
	maxBackoff      = 30 * time.Second
	publishInterval = 500 * time.Millisecond
)

type Agent struct {
	Config   config.Config
	API      API
	Store    TokenStore
	Handlers []Handler
	Version  string
	Log      *slog.Logger
	// Database décrit la base de la zone à chaque signal de présence ; nil sans lanceur.
	Database func(context.Context) api.Database

	paused atomic.Bool
	mu     sync.Mutex
	active map[string]struct{}
}

// Run tourne jusqu'à l'annulation de ctx (SIGTERM) ou le refus de l'identité.
// À l'arrêt, les missions en cours disposent de shutdown_grace pour finir.
func (a *Agent) Run(ctx context.Context) error {
	a.active = map[string]struct{}{}
	handlers := map[string]Handler{}
	capabilities := map[string]struct{}{}
	for _, h := range a.Handlers {
		if slices.Contains(a.Config.Security.AllowedJobTypes, h.Type()) {
			handlers[h.Type()] = h
			for _, c := range h.Capabilities() {
				capabilities[c] = struct{}{}
			}
		}
	}
	types, caps := slices.Sorted(maps.Keys(handlers)), slices.Sorted(maps.Keys(capabilities))

	intake, stopIntake := context.WithCancelCause(ctx)
	defer stopIntake(nil)
	work, stopWork := context.WithCancelCause(context.WithoutCancel(ctx))
	defer stopWork(nil)
	deny := func() { stopIntake(ErrUnauthorized); stopWork(ErrUnauthorized) }

	var background sync.WaitGroup
	beat, stopBeat := context.WithCancel(work)
	defer stopBeat()
	background.Go(func() { a.heartbeats(beat, caps, deny) })

	var running sync.WaitGroup
	if len(types) == 0 {
		a.Log.Warn("aucun type de mission exécutable : l'agent signale seulement sa présence")
		<-intake.Done()
	} else {
		a.poll(intake, work, handlers, types, caps, &running, deny)
	}
	a.Log.Info("arrêt des demandes de mission", "cause", context.Cause(intake).Error())

	drained := make(chan struct{})
	go func() { running.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(a.Config.ShutdownGrace):
		stopWork(errShutdown)
		<-drained
	}
	stopBeat()
	background.Wait()
	if errors.Is(context.Cause(intake), ErrUnauthorized) || errors.Is(context.Cause(work), ErrUnauthorized) {
		return ErrUnauthorized
	}
	return nil
}

// poll n'entretient qu'une demande à la fois et seulement si une place est libre.
func (a *Agent) poll(intake, work context.Context, handlers map[string]Handler, types, caps []string, running *sync.WaitGroup, deny func()) {
	slots := make(chan struct{}, a.Config.Concurrency)
	failures := 0
	for {
		select {
		case <-intake.Done():
			return
		case slots <- struct{}{}:
		}
		if a.paused.Load() {
			<-slots
			if !sleep(intake, beatInterval/3) {
				return
			}
			continue
		}
		asked := time.Now()
		raw, err := a.API.Claim(intake, types, caps, pollWait)
		if err != nil || raw == nil {
			<-slots
			switch {
			case intake.Err() != nil:
				return
			case api.Unauthorized(err):
				deny()
				return
			case err != nil:
				failures++
				a.Log.Warn("demande de mission en échec", "essai", failures, "erreur", err.Error())
				if !sleep(intake, backoff(failures)) {
					return
				}
			default:
				failures = 0
				// Réponse immédiate : le serveur n'a plus de place d'attente longue. Ne pas le marteler.
				if time.Since(asked) < pollWait/2 {
					if !sleep(intake, 5*time.Second+rand.N(2*time.Second)) {
						return
					}
					continue
				}
				// Jitter : évite que tous les agents d'un pool reviennent ensemble.
				if !sleep(intake, rand.N(500*time.Millisecond)) {
					return
				}
			}
			continue
		}
		failures = 0
		running.Go(func() {
			defer func() { <-slots }()
			a.process(work, raw, handlers, deny)
		})
	}
}

func (a *Agent) process(work context.Context, raw []byte, handlers map[string]Handler, deny func()) {
	job, ref, err := contracts.ParseJob(raw)
	if err != nil {
		if ref == nil {
			a.Log.Error("enveloppe illisible ignorée ; le bail expirera")
			return
		}
		// Le détail du validateur pourrait citer le contenu reçu : il n'est ni journalisé ni renvoyé.
		a.Log.Warn("mission refusée", "job_id", ref.JobID, "code", "SCHEMA_UNSUPPORTED")
		a.fail(work, *ref, time.Now().Add(30*time.Second), &policy.Error{Code: "SCHEMA_UNSUPPORTED", Detail: "mission non conforme au contrat connu de l'agent"})
		return
	}
	log := a.Log.With("job_id", job.JobID, "attempt_id", job.AttemptID, "generation", job.Generation, "type", job.Type)
	claimed := time.Now().Add(job.LeaseExpiresAt.Sub(job.ServerTime) / 2)
	job, refuse := policy.Apply(a.Config, job)
	handler := handlers[job.Type]
	if refuse == nil && handler == nil {
		refuse = &policy.Error{Code: "LOCAL_POLICY_DENIED", Detail: "type de mission absent de cet agent"}
	}
	if refuse == nil {
		if err := handler.Validate(job); err != nil {
			refuse = classify(err)
		}
	}
	if refuse != nil {
		log.Warn("mission refusée localement", "code", refuse.Code, "detail", refuse.Detail)
		a.fail(work, job.Ref, claimed, refuse)
		return
	}

	a.track(job.AttemptID, true)
	defer a.track(job.AttemptID, false)
	var state api.LeaseState
	var sent time.Time
	if err := retry(work, claimed, func(c context.Context) (err error) {
		sent = time.Now()
		state, err = a.API.Start(c, job.Ref)
		return err
	}); err != nil {
		if api.Unauthorized(err) {
			deny()
		}
		log.Warn("démarrage refusé", "erreur", err.Error())
		return
	}
	ctx, held := lease.Keep(work, sent, state, func(c context.Context) (api.LeaseState, error) {
		s, err := a.API.Renew(c, job.Ref, "")
		if api.Unauthorized(err) {
			deny()
		}
		return s, err
	})
	defer held.Stop()

	log.Info("mission démarrée")
	result, err := execute(ctx, handler, job)
	outcome, ok := result.(Outcome)
	if !ok {
		outcome = Outcome{Result: result}
	}
	if cause := context.Cause(ctx); cause != nil {
		err = cause // un résultat obtenu après l'arrêt n'est jamais publié
	}
	if err == nil {
		err = retry(ctx, held.Deadline(), func(c context.Context) error { return a.API.Complete(c, job.Ref, outcome.Result, outcome.ArtifactIDs) })
		if err == nil {
			log.Info("mission terminée")
			return
		}
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
	}
	var problem *api.Problem
	switch {
	case errors.Is(err, lease.ErrLost), errors.Is(err, ErrUnauthorized), api.Unauthorized(err):
		log.Warn("bail perdu : résultat abandonné")
	case errors.Is(err, lease.ErrCancelled), errors.As(err, &problem) && problem.Code == "CANCELLATION_REQUESTED":
		log.Info("mission annulée")
		a.fail(context.WithoutCancel(work), job.Ref, held.Deadline(), &policy.Error{Code: "CANCELLED"})
	case errors.As(err, &problem) && problem.Code != "STORAGE_QUOTA_EXCEEDED" && problem.Status == 422:
		log.Error("résultat refusé par le contrat")
		a.fail(work, job.Ref, held.Deadline(), &policy.Error{Code: "SCHEMA_UNSUPPORTED", Detail: "résultat non conforme au contrat du serveur"})
	case problem != nil && problem.Code != "STORAGE_QUOTA_EXCEEDED" && problem.Status == 409:
		log.Warn("résultat refusé", "code", problem.Code) // la tentative n'est plus dans un état qui accepte une réponse
	default: // tout autre refus est signalé : se taire laisserait expirer le bail et rejouer la mission pour rien
		e := classify(err)
		log.Warn("mission en échec", "code", e.Code, "detail", e.Detail)
		a.fail(context.WithoutCancel(work), job.Ref, held.Deadline(), e)
	}
}

// fail signale un échec tant que le bail local est valable ; au-delà, le serveur constatera l'expiration.
func (a *Agent) fail(ctx context.Context, ref contracts.Ref, deadline time.Time, e *policy.Error) {
	if err := retry(ctx, deadline, func(c context.Context) error {
		return a.API.Fail(c, ref, e.Code, e.Retryable, e.Detail)
	}); err != nil {
		a.Log.Warn("échec non transmis", "job_id", ref.JobID, "code", e.Code, "erreur", err.Error())
	}
}

// heartbeats signale la présence et renouvelle le jeton avant son expiration.
func (a *Agent) heartbeats(ctx context.Context, caps []string, deny func()) {
	failures := 0
	for {
		var database api.Database
		if a.Database != nil {
			database = a.Database(ctx)
		}
		state, err := a.API.Heartbeat(ctx, a.Version, caps, a.Config.Concurrency, a.attempts(), database)
		next := beatInterval - 2*time.Second + rand.N(4*time.Second)
		switch {
		case ctx.Err() != nil:
			return
		case api.Unauthorized(err):
			deny()
			return
		case err != nil:
			failures++
			a.Log.Warn("heartbeat en échec", "erreur", err.Error())
			next = min(next, backoff(failures))
		default:
			failures = 0
			if paused := state.DesiredState == "paused"; a.paused.Swap(paused) != paused {
				a.Log.Info("état demandé par le serveur", "etat", state.DesiredState)
			}
			if state.TokenExpiresAt.Sub(state.ServerTime) < rotateBefore && !a.rotate(ctx) {
				// L'ancien jeton ne vit plus que 120 s si la réponse a été perdue : réessayer vite.
				next = 5 * time.Second
			}
		}
		if !sleep(ctx, next) {
			return
		}
	}
}

func (a *Agent) rotate(ctx context.Context) bool {
	token, err := a.API.Rotate(ctx)
	if err != nil {
		a.Log.Warn("rotation du jeton en échec", "erreur", err.Error())
		return false
	}
	a.API.SetToken(token)
	for attempt := 1; ; attempt++ {
		err := a.Store.Save(token)
		if err == nil {
			a.Log.Info("jeton renouvelé")
			return true
		}
		a.Log.Error("jeton renouvelé non enregistré : un redémarrage exigerait un nouvel enrôlement", "erreur", err.Error())
		if attempt == 5 || !sleep(ctx, backoff(attempt)) {
			return true
		}
	}
}

func (a *Agent) track(id string, on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if on {
		a.active[id] = struct{}{}
	} else {
		delete(a.active, id)
	}
}

func (a *Agent) attempts() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Sorted(maps.Keys(a.active))
}

// execute isole une panique du handler : elle ne doit pas faire tomber les autres missions.
func execute(ctx context.Context, h Handler, job contracts.Job) (result any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &policy.Error{Code: "INVALID_INPUT", Detail: "erreur interne du traitement"}
		}
	}()
	return h.Execute(ctx, job)
}

func classify(err error) *policy.Error {
	var e *policy.Error
	var problem *api.Problem
	switch {
	case errors.As(err, &e):
		return e
	case errors.As(err, &problem) && problem.Code == "STORAGE_QUOTA_EXCEEDED":
		return &policy.Error{Code: "STORAGE_QUOTA_EXCEEDED", Detail: "quota de stockage de l'organisation atteint"}
	case errors.As(err, &problem) && !api.Transient(err): // envoi d'artefact refusé
		return &policy.Error{Code: "INVALID_INPUT", Detail: "artefact refusé par le serveur"}
	case problem != nil:
		return &policy.Error{Code: "TRANSIENT_STORAGE", Detail: "stockage du serveur indisponible", Retryable: true}
	case errors.Is(err, lease.ErrDeadline):
		return &policy.Error{Code: "LIMIT_EXCEEDED", Detail: "durée maximale dépassée"}
	case errors.Is(err, errShutdown), errors.Is(err, context.Canceled):
		return &policy.Error{Code: "WORKER_LOST", Detail: "agent arrêté pendant la mission", Retryable: true}
	case api.Transient(err) && errors.Is(err, context.DeadlineExceeded):
		return &policy.Error{Code: "NETWORK_TIMEOUT", Detail: "délai réseau dépassé", Retryable: true}
	default: // jamais le texte brut d'une erreur inconnue
		return &policy.Error{Code: "INVALID_INPUT", Detail: fmt.Sprintf("erreur non classée (%T)", err)}
	}
}

// retry rejoue une requête idempotente sur panne transitoire, sans jamais dépasser l'échéance.
func retry(ctx context.Context, deadline time.Time, call func(context.Context) error) error {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for delay := publishInterval; ; delay = min(2*delay, 5*time.Second) {
		err := call(ctx)
		if !api.Transient(err) || !sleep(ctx, delay) {
			return err
		}
	}
}

func backoff(failures int) time.Duration {
	d := min(time.Second<<min(failures-1, 5), maxBackoff)
	return d/2 + rand.N(d/2)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
