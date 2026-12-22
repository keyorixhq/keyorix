package core

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/identcanon"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// KCANON-1: adapters binding the identifier-canonicalisation oracle
// (internal/fuzzutil/identcanon) to the in-process core API. One world per
// kind; every case uses a base name unique within it, so a variant of one case
// can never collide with another case's objects.

const canonPassword = "Zq8!vT3#mW9$pL2&xR6"

type canonWorld struct {
	t       *testing.T
	c       *KeyorixCore
	st      *store.LocalStorage
	actor   uint
	denied  uint // a user holding no role, ACL or share anywhere
	project uint
	env     uint
	n       int
}

func newCanonWorld(t *testing.T) *canonWorld {
	t.Helper()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	w := &canonWorld{t: t, c: c, st: st, actor: adminID(t, st)}
	u, err := c.CreateUser(ctx, &CreateUserRequest{Username: "nobody.user", Email: "nobody@example.com", DisplayName: "Nobody", Password: canonPassword})
	require.NoError(t, err)
	w.denied = u.ID
	p, err := c.CreateProjectWithEnvs(ctx, "canon world", "", []string{"dev"})
	require.NoError(t, err)
	w.project = p.ID
	envs, err := c.ListEnvironmentsByProject(ctx, p.ID)
	require.NoError(t, err)
	require.Len(t, envs, 1)
	w.env = envs[0].ID
	return w
}

// next returns a number unique within the world.
func (w *canonWorld) next() int { w.n++; return w.n }

func classify(err error) identcanon.Outcome {
	switch {
	case err == nil:
		return identcanon.Created
	case errors.Is(err, storage.ErrDuplicateUsername), errors.Is(err, storage.ErrDuplicateEmail),
		errors.Is(err, storage.ErrDuplicateProjectName), errors.Is(err, storage.ErrDuplicateRoleName),
		errors.Is(err, storage.ErrDuplicateSecretName), errors.Is(err, ErrUserAlreadyExists), errors.Is(err, ErrSecretAlreadyExists):
		return identcanon.Duplicate
	case errors.Is(err, ErrValidation), errors.Is(err, ErrRoleValidation), errors.Is(err, ErrSecretInvalidInput):
		return identcanon.Rejected
	}
	return identcanon.Failed
}

// canonFailedSamples keeps the most recent unclassified error for the report.
var canonFailedSamples = map[string]string{}

type canonAdapter struct {
	w      *canonWorld
	kind   string
	maxLen int
	create func(name string) (uint, error)
	lookup func(name string) (identcanon.Found, error)
	denied func(name string) (identcanon.Allow, error)
	// tally counts Create outcomes (the X creates are all Created).
	tally [4]int
}

func (a *canonAdapter) Kind() string { return a.kind }
func (a *canonAdapter) MaxLen() int  { return a.maxLen }
func (a *canonAdapter) Create(name string) (uint, identcanon.Outcome, error) {
	id, err := a.create(name)
	o := classify(err)
	a.tally[o]++
	if o == identcanon.Failed {
		canonFailedSamples[a.kind] = err.Error()
	}
	return id, o, nil
}
func (a *canonAdapter) Lookup(name string) (identcanon.Found, error) { return a.lookup(name) }
func (a *canonAdapter) Denied(name string) (identcanon.Allow, error) {
	if a.denied == nil {
		return identcanon.Allow{}, nil
	}
	return a.denied(name)
}

func notFound(err error) (identcanon.Found, error) {
	if err == nil {
		return identcanon.Found{}, nil
	}
	// Only the typed "absent" answers count as not-found; any other error is an
	// infrastructure failure the caller must see, not a silent "not found".
	if errors.Is(err, storage.ErrUserNotFound) || errors.Is(err, storage.ErrProjectNotFound) ||
		errors.Is(err, storage.ErrRoleNotFound) || errors.Is(err, storage.ErrSecretNotFound) {
		return identcanon.Found{}, nil
	}
	return identcanon.Found{}, err
}

func (w *canonWorld) usernameAdapter() *canonAdapter {
	ctx := context.Background()
	return &canonAdapter{w: w, kind: "username", maxLen: usernameMaxLen,
		create: func(name string) (uint, error) {
			u, err := w.c.CreateUser(ctx, &CreateUserRequest{Username: name, Email: fmt.Sprintf("u%d@example.com", w.next()), DisplayName: "T", Password: canonPassword})
			if err != nil {
				return 0, err
			}
			return u.ID, nil
		},
		lookup: func(name string) (identcanon.Found, error) {
			u, err := w.c.GetUserByUsername(ctx, name)
			if err != nil {
				return notFound(err)
			}
			return identcanon.Found{OK: true, ID: u.ID, Label: u.Username}, nil
		},
	}
}

func (w *canonWorld) emailAdapter() *canonAdapter {
	ctx := context.Background()
	return &canonAdapter{w: w, kind: "email", maxLen: 254,
		create: func(name string) (uint, error) {
			u, err := w.c.CreateUser(ctx, &CreateUserRequest{Username: fmt.Sprintf("em.user.%d", w.next()), Email: name, DisplayName: "T", Password: canonPassword})
			if err != nil {
				return 0, err
			}
			return u.ID, nil
		},
		lookup: func(name string) (identcanon.Found, error) {
			u, err := w.c.GetUserByEmail(ctx, name)
			if err != nil {
				return notFound(err)
			}
			return identcanon.Found{OK: true, ID: u.ID, Label: u.Email}, nil
		},
		// The CLI diagnostic addressed by email: a role-less user must hold nothing.
		denied: func(name string) (identcanon.Allow, error) {
			u, err := w.c.GetUserByEmail(ctx, name)
			if err != nil {
				return identcanon.Allow{Applicable: true}, nil
			}
			ok, _ := w.c.HasPermissionByEmail(ctx, name, "secrets", "read")
			return identcanon.Allow{Applicable: true, Allowed: ok, Resolved: u.ID}, nil
		},
	}
}

func (w *canonWorld) projectAdapter() *canonAdapter {
	ctx := context.Background()
	return &canonAdapter{w: w, kind: "project", maxLen: maxProjectNameLen,
		create: func(name string) (uint, error) {
			p, err := w.c.CreateProject(ctx, name, "")
			if err != nil {
				return 0, err
			}
			return p.ID, nil
		},
		lookup: func(name string) (identcanon.Found, error) {
			p, err := w.st.GetProjectByName(ctx, name)
			if err != nil {
				return notFound(err)
			}
			return identcanon.Found{OK: true, ID: p.ID, Label: p.Name}, nil
		},
	}
}

func (w *canonWorld) roleAdapter() *canonAdapter {
	ctx := context.Background()
	return &canonAdapter{w: w, kind: "role", maxLen: 100,
		create: func(name string) (uint, error) {
			r, _, err := w.c.CreateRole(ctx, w.actor, name, "", nil)
			if err != nil {
				return 0, err
			}
			return r.ID, nil
		},
		lookup: func(name string) (identcanon.Found, error) {
			// The read route's lookup (folds). The grant paths use the exact
			// GetRoleByName on purpose; see identcanon_gap_test.go.
			r, err := w.st.GetRoleByNameFolded(ctx, name)
			if err != nil {
				return notFound(err)
			}
			return identcanon.Found{OK: true, ID: r.ID, Label: r.Name}, nil
		},
	}
}

func (w *canonWorld) secretAdapter() *canonAdapter {
	ctx := context.Background()
	return &canonAdapter{w: w, kind: "secret", maxLen: 255,
		create: func(name string) (uint, error) {
			s, err := w.c.CreateSecret(ctx, &CreateSecretRequest{Name: name, Value: []byte("v:" + name), ProjectID: w.project, EnvironmentID: w.env, Type: "password", CreatedBy: "admin", OwnerID: w.actor})
			if err != nil {
				return 0, err
			}
			return s.ID, nil
		},
		lookup: func(name string) (identcanon.Found, error) {
			s, err := w.c.GetSecretByName(ctx, name, w.project, w.env)
			if err != nil {
				return notFound(err)
			}
			return identcanon.Found{OK: true, ID: s.ID, Label: s.Name}, nil
		},
		denied: func(name string) (identcanon.Allow, error) {
			s, err := w.c.GetSecretByNameWithPermissionCheck(ctx, name, w.project, w.env, w.denied)
			if err != nil {
				return identcanon.Allow{Applicable: true}, nil
			}
			return identcanon.Allow{Applicable: true, Allowed: true, Resolved: s.ID}, nil
		},
	}
}

// canonSeeds: a base per kind, shaped like what the kind accepts, with a capital,
// an accent-free ASCII body (so the case classes bite) and room for the counter.
var canonSeeds = map[string]string{
	"username": "Alice.Smith%d",
	"email":    "Alice.Smith%d@Example.com",
	"project":  "Alice Project %d",
	"role":     "Alice Role %d",
	"secret":   "Db/Main_Key%d",
}

func (w *canonWorld) adapter(kind string) *canonAdapter {
	switch kind {
	case "username":
		return w.usernameAdapter()
	case "email":
		return w.emailAdapter()
	case "project":
		return w.projectAdapter()
	case "role":
		return w.roleAdapter()
	}
	return w.secretAdapter()
}

var canonKinds = []string{"username", "email", "project", "role", "secret"}
