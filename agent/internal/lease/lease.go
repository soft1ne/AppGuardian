// Package lease tient un bail en vie et arrête le travail dès qu'il ne peut plus être prouvé.
package lease

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/api"
)

// Causes d'arrêt du travail, lisibles par context.Cause.
var (
	ErrLost      = errors.New("bail perdu")
	ErrCancelled = errors.New("annulation demandée par le serveur")
	ErrDeadline  = errors.New("échéance dure atteinte")
)

const (
	maxMargin   = 10 * time.Second
	maxInterval = 20 * time.Second
	retryDelay  = time.Second
)

// Lease est un bail actif. L'échéance est monotone et locale : l'horloge murale de l'agent n'intervient pas.
type Lease struct {
	mu       sync.Mutex
	deadline time.Time
	margin   time.Duration
	cancel   context.CancelCauseFunc
	done     chan struct{}
}

// Keep démarre le renouvellement. sent est l'instant précédant l'envoi de la requête qui a produit state :
// la durée restante est ainsi toujours sous-estimée. Le contexte retourné porte la cause d'arrêt.
func Keep(parent context.Context, sent time.Time, state api.LeaseState, renew func(context.Context) (api.LeaseState, error)) (context.Context, *Lease) {
	remaining := state.LeaseExpiresAt.Sub(state.ServerTime)
	l := &Lease{margin: min(maxMargin, remaining/3), done: make(chan struct{})}
	l.update(sent, state)
	leaseCtx, cancel := context.WithCancelCause(parent)
	l.cancel = cancel
	// Deux marges avant l'échéance dure : il reste le temps de signaler le dépassement.
	work, stop := context.WithDeadlineCause(leaseCtx, sent.Add(state.HardDeadlineAt.Sub(state.ServerTime)-2*l.margin), ErrDeadline)
	if state.CancelRequested {
		cancel(ErrCancelled)
	}
	go func() {
		defer close(l.done)
		defer stop()
		l.loop(leaseCtx, min(maxInterval, remaining/4), renew)
	}()
	return work, l
}

// Deadline est l'instant après lequel plus rien ne doit être publié.
func (l *Lease) Deadline() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.deadline
}

// Stop arrête le renouvellement et attend sa fin.
func (l *Lease) Stop() {
	l.cancel(context.Canceled)
	<-l.done
}

func (l *Lease) update(sent time.Time, s api.LeaseState) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.deadline = sent.Add(s.LeaseExpiresAt.Sub(s.ServerTime) - l.margin)
}

func (l *Lease) loop(ctx context.Context, interval time.Duration, renew func(context.Context) (api.LeaseState, error)) {
	wait := interval
	for {
		left := time.Until(l.Deadline())
		if left <= 0 {
			l.cancel(ErrLost)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(wait, left)):
		}
		if time.Until(l.Deadline()) <= 0 {
			continue
		}
		sent := time.Now()
		call, done := context.WithDeadline(ctx, l.Deadline())
		state, err := renew(call)
		done()
		switch {
		case err == nil && state.CancelRequested:
			l.update(sent, state)
			l.cancel(ErrCancelled)
			return
		case err == nil:
			l.update(sent, state)
			wait = interval
		case api.Transient(err):
			wait = min(retryDelay, interval)
		default: // 401, 404, 409 : le serveur ne reconnaît plus ce bail.
			l.cancel(ErrLost)
			return
		}
	}
}
