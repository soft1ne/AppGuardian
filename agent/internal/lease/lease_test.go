package lease

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/api"
)

// state simule un serveur dont l'horloge est décalée d'une heure : seules les durées comptent.
func state(left, hard time.Duration) api.LeaseState {
	now := time.Now().Add(-time.Hour)
	return api.LeaseState{ServerTime: now, LeaseExpiresAt: now.Add(left), HardDeadlineAt: now.Add(hard)}
}

func TestRenewalKeepsWorkAliveUntilTheHardDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start, calls := time.Now(), 0
		ctx, l := Keep(context.Background(), start, state(90*time.Second, 900*time.Second), func(context.Context) (api.LeaseState, error) {
			calls++
			left := 900*time.Second - time.Since(start)
			return state(min(90*time.Second, left), left), nil
		})
		<-ctx.Done()
		if got := time.Since(start); got != 880*time.Second || !errors.Is(context.Cause(ctx), ErrDeadline) {
			t.Fatal(got, context.Cause(ctx))
		}
		if !l.Deadline().After(time.Now()) {
			t.Fatal("aucun temps restant pour signaler le dépassement")
		}
		l.Stop()
		if calls < 43 || calls > 44 { // toutes les 20 s
			t.Fatal(calls)
		}
	})
}

func TestNetworkLossStopsWorkBeforeTheServerExpiresTheLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, l := Keep(context.Background(), start, state(90*time.Second, 900*time.Second), func(context.Context) (api.LeaseState, error) {
			return api.LeaseState{}, errors.New("réseau coupé")
		})
		<-ctx.Done()
		if got := time.Since(start); got != 80*time.Second || !errors.Is(context.Cause(ctx), ErrLost) {
			t.Fatal(got, context.Cause(ctx))
		}
		l.Stop()
	})
}

func TestHangingRenewalCannotOutliveTheLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, l := Keep(context.Background(), start, state(90*time.Second, 900*time.Second), func(c context.Context) (api.LeaseState, error) {
			<-c.Done()
			return api.LeaseState{}, c.Err()
		})
		<-ctx.Done()
		if got := time.Since(start); got != 80*time.Second {
			t.Fatal(got)
		}
		l.Stop()
	})
}

// Une réponse lente ne prolonge pas le bail au-delà de ce que le serveur a accordé à l'envoi.
func TestSlowResponseIsCountedFromTheRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		_, l := Keep(context.Background(), start, state(90*time.Second, 900*time.Second), func(context.Context) (api.LeaseState, error) {
			s := state(90*time.Second, 800*time.Second)
			time.Sleep(15 * time.Second)
			return s, nil
		})
		time.Sleep(36 * time.Second)
		if got := l.Deadline().Sub(start); got != 100*time.Second { // 20 (envoi) + 90 - 10 (marge)
			t.Fatal(got)
		}
		l.Stop()
	})
}

func TestServerRefusalAndCancellationStopImmediately(t *testing.T) {
	for name, c := range map[string]struct {
		state api.LeaseState
		err   error
		want  error
	}{
		"409":        {err: &api.Problem{Status: 409, Code: "LEASE_LOST"}, want: ErrLost},
		"401":        {err: &api.Problem{Status: 401}, want: ErrLost},
		"annulation": {state: api.LeaseState{CancelRequested: true}, want: ErrCancelled},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				ctx, l := Keep(context.Background(), start, state(90*time.Second, 900*time.Second), func(context.Context) (api.LeaseState, error) {
					s := state(60*time.Second, 800*time.Second)
					s.CancelRequested = c.state.CancelRequested
					return s, c.err
				})
				<-ctx.Done()
				if time.Since(start) != 20*time.Second || !errors.Is(context.Cause(ctx), c.want) {
					t.Fatal(time.Since(start), context.Cause(ctx))
				}
				l.Stop()
			})
		})
	}
}
