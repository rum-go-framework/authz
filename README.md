# authz

A small, application-agnostic authorization library for Go built on the *subject–action–object* model. Every check answers "may this **subject** perform this **action** on this **object**?".

You write the answers (policies) as plain Go code. `authz` registers them, dispatches to them, and turns denials into typed errors and log records.

Use it to centralize "who may do what" in services and handlers. It is **not** authentication: it never verifies who the subject is, so run your authentication first (for example with [authn](https://github.com/rum-go-framework/authn)) and pass the trusted subject in.

It is also not a policy language or a roles framework: a policy is a Go function, and roles, if you have them, live on your own user type.

## Install

```sh
go get github.com/rum-go-framework/authz
```

The zerolog adapter is optional, only needed if you log with zerolog:

```sh
go get github.com/rum-go-framework/authz/zerologadapter
```

Go 1.23 or newer. The core package depends on the standard library only.

## Quick start

An engine with one policy, and a handler that maps the outcome to HTTP statuses:

```go
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/rum-go-framework/authz"
)

type User struct {
	ID   int64
	Role string
}

// Type parameters: resource kind R, action A, subject S.
var engine = authz.NewEngine[string, string, *User](
	authz.WithDenyUnknownResources(),
	authz.WithLogger(slog.Default()),
)

func init() {
	engine.RegisterFunc("report", func(
		ctx context.Context,
		req authz.Request[string, *User],
	) (bool, error) {
		// Anything but an admin is denied.
		return req.Subject.Role == "admin", nil
	})
}

// user is the already-authenticated subject; unauthenticated requests
// must be rejected (401) before authorization runs.
func readReport(w http.ResponseWriter, r *http.Request, user *User) {
	err := engine.Require(r.Context(), user, "report", "read", r.PathValue("id"))

	var denied *authz.UnauthorizedError
	switch {
	case err == nil:
		// authorized: proceed
	case errors.As(err, &denied):
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	default:
		// Policy or loader failure: not a denial, never treat as allow.
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}
```

`Require` returns `nil` when allowed and an `*UnauthorizedError` when denied.

`Check` returns `(bool, error)` for when you want to branch yourself (for example to hide a button). It reserves the error for failures, never for denials. The boolean is always `false` when the error is non-nil, even if a checker returned `true` alongside an error.

## Concepts

| Term | In the API | Meaning |
|---|---|---|
| Subject | type parameter `S` | The actor: your user type. Never inspected or logged. |
| Resource | type parameter `R` (`comparable`) | The kind of thing accessed; selects the policy. |
| Action | type parameter `A` (`comparable`) | What the subject wants to do. |
| Object | `ObjectID string`, or a loaded value | The specific thing, such as document `"doc-123"`. |

The object ID is empty for collection-level actions (create, list).

Policies receive these already typed, with no `any` or type assertions. `R` and `A` are rendered with `fmt.Sprint` only in denial errors and log records, so give them a `String()` method for readable output.

Generic types share one parameter order: identifier types first (`R`, then `A`), then the subject `S`, then the object type `T`. You spell the parameters out only at `NewEngine`; the rest is inferred.

## Choosing `R` and `A`

Both only need `comparable`, so strictness is up to you.

### Plain strings

No ceremony, no protection. A typo compiles and fails at run time.

### Named string types

`type Action string` plus constants is documentation, not enforcement. Untyped literals still convert, so `engine.Require(ctx, u, res, "strat", id)` compiles.

### Opaque struct types

Opaque struct types are literal-proof. Define them in one package:

```go
package appz

type Action struct{ name string }

func (a Action) String() string { return a.name }

var (
	ActionRead  = Action{name: "read"}
	ActionStart = Action{name: "start"}
)
```

Outside `appz`, string literals don't convert, `Action{name: "x"}` doesn't compile, and `appz.ActionStrat` is an undeclared identifier.

A struct of comparable fields is `comparable` without any method; `String()` only makes errors and logs print `start` instead of `{start}`.

The zero value `Action{}` can still be constructed outside the package. It is harmless as long as your policies deny unmatched actions.

## Policies for real resources

To decide on the object itself (ownership, state), implement a `ResourceChecker` (decision) and an `ObjectLoader` (fetch by `ObjectID`), and combine them with `Wrap`:

```go
type Document struct {
	OwnerID  int64
	IsPublic bool
}

type DocumentPolicy struct{}

func (DocumentPolicy) Can(
	ctx context.Context,
	user *User,
	action string,
	doc Document,
) (bool, error) {
	switch action {
	case "read":
		return doc.IsPublic || doc.OwnerID == user.ID, nil
	case "update", "delete":
		return doc.OwnerID == user.ID, nil
	}
	return false, nil // unknown action: deny
}

type DocumentLoader struct{ repo *DocumentRepo }

func (l DocumentLoader) Load(ctx context.Context, id string) (Document, error) {
	docID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return Document{}, err
	}
	return l.repo.GetByID(ctx, docID)
}

engine.Register("document", authz.Wrap(DocumentPolicy{}, DocumentLoader{repo}))
```

`engine.Require(ctx, user, "document", "update", "17")` now loads document 17 through your loader and asks the policy.

Loader errors pass through unchanged, so callers can tell a missing object (404) from a denial (403).

`ObjectID` is a string because that is how identifiers reach an application's boundary (path segments, message fields). The loader is where you convert it to `int64`, a UUID, etc.

`WrapFunc(checkFn, loadFn)` is `Wrap` for plain functions, and `RegisterFunc` registers a bare `func(ctx, Request[A, S]) (bool, error)`.

### Collection-level actions

Actions without an object (create, list) are requests with an empty `ObjectID`, decided by a `CollectionChecker`.

Use `WrapHybrid` when a resource has both levels, and `WrapCollectionOnly` when it only has collection-level actions:

```go
type DocumentCollectionPolicy struct{}

func (DocumentCollectionPolicy) CanCollection(
	ctx context.Context,
	user *User,
	action string,
) (bool, error) {
	switch action {
	case "list":
		return true, nil
	case "create":
		return user.Role != "guest", nil
	}
	return false, nil
}

engine.Register("document", authz.WrapHybrid(
	DocumentPolicy{},           // ObjectID != ""
	DocumentCollectionPolicy{}, // ObjectID == ""
	DocumentLoader{repo},
))

// Collection policy.
_ = engine.Require(ctx, user, "document", "create", "")
// Loader + object policy.
_ = engine.Require(ctx, user, "document", "update", "17")
```

`WrapHybrid` panics at wiring time on a `nil` collection checker, so a miswired resource fails at startup instead of silently denying.

The routing is purely by `ObjectID == ""`: see the anti-patterns below.

### When you already have the object

In a service layer you usually loaded the object to work on it. `CheckObject` / `RequireObject` authorize that value directly and skip the loader:

```go
doc, err := s.repo.GetByID(ctx, id)
if err != nil {
	return err
}
err = s.authz.RequireObject(ctx, user, "document", "update", doc)
if err != nil {
	return err
}
// apply the patch to the same doc you authorized
```

This works with checkers built by `Wrap`, `WrapFunc` and `WrapHybrid`. The value's dynamic type must be exactly `T` (a `*Document` is not a `Document`), otherwise you get `ErrObjectType`.

Checkers from `RegisterFunc` or `WrapCollectionOnly` return `ErrNoObjectChecker`.

## Engine

### Creating and registering

```go
func NewEngine[R, A comparable, S any](
	modifiers ...ConfigModifier,
) *Engine[R, A, S]
```

Creates an engine. `Register(resource, checker)` and `RegisterFunc(resource, fn)` bind a policy to a resource kind and replace any previous one.

Both panic on a `nil` checker, so a miswired resource fails at startup.

### Checking

`Check` and `Require` take `(ctx, subject, resource, action, objectID)` and decide by `ObjectID`: `Check` returns `(bool, error)`, `Require` returns an error on denial.

`CheckObject` and `RequireObject` take `(ctx, subject, resource, action, obj)` and do the same for an already-loaded object.

### Diagnostics

`HasChecker(resource)` and `Resources()` are for boot-time wiring assertions and diagnostics.

Assert your wiring at startup, especially with `WithDenyUnknownResources` (which turns a typo in a resource name into a silent 403):

```go
for _, r := range []string{"document", "report"} {
	if !engine.HasChecker(r) {
		log.Fatalf("authz: no policy registered for %q", r)
	}
}
```

### Options

- `WithDenyUnknownResources()`: unknown resource kinds are a plain denial instead of `ErrNoChecker`.
- `WithLogger(*slog.Logger)`: logs denials from `Require` / `RequireObject` at `Warn` with `resource`, `action`, `object_id`. The subject is never logged.

Defaults: unknown resources return `ErrNoChecker`, nothing is logged. There is deliberately no fail-open mode.

### Logging with zerolog

`zerologadapter.Handler` wraps a `*zerolog.Logger` as a `slog.Handler`, so you do not need a second logging stack:

```go
import (
	"log/slog"

	"github.com/rs/zerolog"

	"github.com/rum-go-framework/authz"
	"github.com/rum-go-framework/authz/zerologadapter"
)

func newEngine(zlogger *zerolog.Logger) *authz.Engine[string, string, *User] {
	return authz.NewEngine[string, string, *User](
		authz.WithLogger(slog.New(zerologadapter.Handler(zlogger))),
	)
}
```

Slog levels map to zerolog `debug`/`info`/`warn`/`error`. Timestamps and source location are not forwarded (the zerolog logger's own configuration applies, e.g. `.Timestamp()`).

Slog groups are flattened to dot-separated keys (`req.id`). An empty-key group such as `slog.Group("", ...)` inlines its attributes under the current group prefix.

## Errors

### UnauthorizedError

Returned by `Require` and `RequireObject` when the policy said no. It matches `errors.Is(err, ErrUnauthorized)`.

Fields: `Resource` and `Action` (strings, the `fmt.Sprint` of `R` and `A`), and `ObjectID` (empty for collection actions and `RequireObject`).

`UnauthorizedError.Error()` embeds the action, resource and object ID: use it for logs, not for client-facing bodies.

### Sentinel errors

- `ErrNoChecker`: no checker registered for the resource (unless `WithDenyUnknownResources`). Returned by all four check methods.
- `ErrMissingObjectID`: an object-level checker from `Wrap` / `WrapFunc` got an empty `ObjectID`.
- `ErrUnexpectedObjectID`: a `WrapCollectionOnly` checker got an `ObjectID`.
- `ErrNoObjectChecker`: the registered checker cannot take loaded objects. Returned by `CheckObject` and `RequireObject`.
- `ErrObjectType`: the object is not of the checker's type `T`. Returned by `CheckObject` and `RequireObject`.

Your own loader and policy errors are passed through unchanged by all methods.

## Concurrency

All engine methods are safe for concurrent use; there is no `Close`.

Policies run on every check and nothing is cached, so cache inside your loader or policy where you know the invalidation rules.

`Check` and `Require` take the `context.Context` you pass and hand it to your loader and policy.

## Anti-patterns

### Default-allow policies

The engine has no fail-open mode, but a policy can create one. Every `switch` must end in a denial:

```go
// Wrong: a new or mistyped action is allowed.
default:
	return true, nil

// Right
return false, nil
```

### Authorizing before authenticating

`authz` trusts the subject. Resolve and verify it first, and reject unauthenticated requests before the check. Do not feed an anonymous placeholder in and hope a policy denies it.

A `nil` `*User` makes `req.Subject.Role` panic inside the policy.

```go
// Wrong: user may be nil or unverified.
err := engine.Require(ctx, userFromContext(ctx), "report", "read", id)

// Right
user, ok := authenticated(ctx)
if !ok {
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return
}
err := engine.Require(ctx, user, "report", "read", id)
```

### Treating non-denial errors as allow

Only `nil` means allowed. `Require` returns `ErrNoChecker`, loader failures and policy errors as plain errors, not as `*UnauthorizedError`:

```go
// Wrong: a loader outage or a missing checker lets the request through.
if errors.Is(err, authz.ErrUnauthorized) {
	return forbidden()
}

// Right
if err != nil {
	return failOrDeny(err)
}
```

With `Check`, test `err` before the boolean.

### Leaving unknown resources open to interpretation

With the default, an unregistered resource yields `ErrNoChecker`, which is only safe if every caller treats every error as a failure (previous point).

`WithDenyUnknownResources()` makes it a denial, so `Require`'s `*UnauthorizedError` handling covers it too. Because that also hides typos behind 403s, pair it with `HasChecker` assertions at boot and prefer typed `R`/`A`.

### Letting an empty ID reach a hybrid resource

`WrapHybrid` routes by `ObjectID == ""`. If an object ID comes from the client (a missing path segment, an empty field) and you pass it straight through, an object-level request becomes a collection-level check. Any action name that both policies grant is then decided at the wrong level.

Validate that object-level requests carry an ID before calling `Require`.

### Authorizing one object and using another

`Require(..., "update", id)` loads the object, and your handler then loads it again; the two can differ under concurrent writes.

Load once and use `RequireObject` on the value you mutate.

### Leaking existence through status codes

Returning 404 for missing and 403 for denied tells a caller which IDs exist. If that matters, answer 404 for both.

### Echoing `denied.Error()` to clients

It includes the resource, action and object ID. Return a generic `forbidden` and log the detail.

## Testing

The module ships no test helpers. Policies are plain values, so test them by calling `Can` / `CanCollection` directly, and test wiring with a real `Engine` plus `HasChecker`.
