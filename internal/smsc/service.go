package smsc

import (
	"context"
	"slices"
	"time"
)

// Repository methods in a transaction use the same authorized peer and commit together.
type Repository interface {
	Now() time.Time
	Routes(Address) ([]string, error)
	PriorSubmission(Submission, string) (*Accepted, error)
	Enqueue(Submission, string, Outgoing) (*Accepted, error)
	Claim(string) (*Assignment, error)
	LockAttempt(Event) (Attempt, error)
	AppendEvent(Event, string) (bool, error)
	ApplyTransition(Event, Transition, time.Time) error
	UpdatePresence(Reachability, string) (Receipt, error)
	Lookup(Lookup) (Record, error)
}

type UnitOfWork interface {
	Within(context.Context, Peer, func(Repository) error) error
}

type Outgoing struct {
	Recipient            Address
	TPDU, ReportPrefix   string
	Expires              time.Time
	Routes, ReturnRoutes []string
}

type Service struct {
	store    UnitOfWork
	validity time.Duration
}

func New(store UnitOfWork, validity time.Duration) *Service { return &Service{store, validity} }
func transact[T any](ctx context.Context, store UnitOfWork, peer Peer, op func(Repository) (T, error)) (T, error) {
	var out T
	err := store.Within(ctx, peer, func(repo Repository) error {
		var err error
		out, err = op(repo)
		return err
	})
	if err != nil {
		var zero T
		return zero, err
	}
	return out, nil
}

func (s *Service) Submit(ctx context.Context, p Peer, r Submission, payload string) (*Accepted, error) {
	return transact(ctx, s.store, p, func(tx Repository) (*Accepted, error) {
		old, err := tx.PriorSubmission(r, payload)
		if old != nil || err != nil {
			return old, err
		}
		if r.SCAddress != p.SCAddress {
			return nil, InvalidSC
		}
		back, err := tx.Routes(r.Sender)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(back, p.Gateway) {
			return nil, Forbidden
		}
		d, err := decodeSubmission(r.SubmitTPDU, r.Sender, tx.Now(), s.validity)
		if err != nil {
			return nil, err
		}
		routes, err := tx.Routes(d.recipient)
		if err != nil {
			return nil, err
		}
		if len(routes) == 0 {
			return nil, Unsupported
		}
		msg := Outgoing{
			Recipient: d.recipient, TPDU: d.mt, ReportPrefix: d.reportPrefix,
			Expires: d.expires, Routes: routes, ReturnRoutes: back,
		}
		return tx.Enqueue(r, payload, msg)
	})
}

func (s *Service) Claim(ctx context.Context, p Peer, r Claim) (*Assignment, error) {
	return transact(ctx, s.store, p, func(tx Repository) (*Assignment, error) { return tx.Claim(r.ClaimID) })
}

func (s *Service) Report(ctx context.Context, p Peer, e Event, payload string) (Receipt, error) {
	return transact(ctx, s.store, p, func(tx Repository) (Receipt, error) {
		a, err := tx.LockAttempt(e)
		if err != nil {
			return Receipt{}, err
		}
		fresh, err := tx.AppendEvent(e, payload)
		if err != nil {
			return Receipt{}, err
		}
		if !fresh {
			return Receipt{"duplicate"}, nil
		}
		transition, err := a.Apply(e, p.Domain)
		if err != nil {
			return Receipt{}, err
		}
		return Receipt{transition.Disposition}, tx.ApplyTransition(e, transition, a.Now)
	})
}

func (s *Service) Reachability(ctx context.Context, p Peer, r Reachability, payload string) (Receipt, error) {
	return transact(ctx, s.store, p, func(tx Repository) (Receipt, error) {
		routes, err := tx.Routes(r.Subscriber)
		if err != nil {
			return Receipt{}, err
		}
		if r.Domain != p.Domain || !slices.Contains(routes, p.Gateway) {
			return Receipt{}, Forbidden
		}
		return tx.UpdatePresence(r, payload)
	})
}

func (s *Service) Lookup(ctx context.Context, p Peer, q Lookup) (Record, error) {
	return transact(ctx, s.store, p, func(tx Repository) (Record, error) { return tx.Lookup(q) })
}
