// Copyright (C) 2022 Storj Labs, Inc.
// See LICENSE for copying information.

package middleware

import (
	"net/http"
	"sync"

	"github.com/spacemonkeygo/monkit/v3"

	"storj.io/common/grant"
)

// NewConcurrentRequestsLimiter constructs a Limiter that limits using a key from credentials.
// It relies on the AccessKey middleware being run to append credentials to the request context.
func NewConcurrentRequestsLimiter(allowed uint, limitFunc func(w http.ResponseWriter, r *http.Request)) *Limiter {
	return NewLimiter(allowed, getLimitKey, limitFunc)
}

// getLimitKey retrieves a key used to identify the project for limiting requests.
func getLimitKey(r *http.Request) (identifier string, err error) {
	return LimitKey(GetAccess(r.Context()))
}

// LimitKey returns the key that identifies the user of credentials for limiting requests.
func LimitKey(credentials *Credentials) (identifier string, err error) {
	if credentials == nil || credentials.AccessGrant == "" {
		return "", ParseV4CredentialError.New("missing access grant")
	}
	if credentials.PublicProjectID != "" {
		return credentials.PublicProjectID, nil
	}

	// fallback to macaroon head if the credentials don't contain public project ID. This is likely because the
	// authservice record is old and hasn't been backfilled with the ID yet, or the ID couldn't be resolved due
	// to a connectivity issue between authservice and the satellite.
	access, err := grant.ParseAccess(credentials.AccessGrant)
	if err != nil {
		return "", err
	}

	return string(access.APIKey.Head()), err
}

// Limiter imposes a limit per key.
type Limiter struct {
	allowed   uint // maximum concurrent allowed
	keyFunc   func(*http.Request) (string, error)
	limitFunc func(w http.ResponseWriter, r *http.Request)

	limits map[string]uint
	m      sync.Mutex
}

// NewLimiter constructs a concurrency Limiter. Error and Limit functions are user defined
// in part because referencing the "minio" package here would cause an import loop.
func NewLimiter(allowed uint, keyFunc func(*http.Request) (string, error), limitFunc func(w http.ResponseWriter, r *http.Request)) *Limiter {
	return &Limiter{
		allowed:   allowed,
		limits:    make(map[string]uint),
		keyFunc:   keyFunc,
		limitFunc: limitFunc,
	}
}

// limitFunc is looked up once because a lookup by name builds the name each time. It's
// looked up on first use, so Limit's stats only appear once something is limited.
var limitFunc = sync.OnceValue(func() *monkit.Func { return mon.FuncNamed("Limit") })

// LimitFunc returns the monkit function whose task Limit runs each request under, for callers
// that limit with Acquire and Release instead.
func LimitFunc() *monkit.Func {
	return limitFunc()
}

// Limit applies per-key request concurrency limiting as an HTTP middleware.
func (l *Limiter) Limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		ctx := r.Context()
		defer limitFunc().Task(&ctx)(&err)
		key, err := l.keyFunc(r)
		if err != nil {
			// its easiest to let other parts of the code handle auth errors
			// we do want to continue rate limiting all unauthorized users
			key = ""
		}
		ok := l.Acquire(key)
		defer l.Release(key)
		if !ok {
			l.limitFunc(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Acquire counts a request for key and reports whether it's within the limit. Release must
// follow either way, so a request that's turned away still counts until it's answered.
// Acquire and Release use neither the key function nor the limit function, so a Limiter
// that's only used through them can be made without them.
func (l *Limiter) Acquire(key string) (ok bool) {
	l.m.Lock()
	defer l.m.Unlock()
	l.limits[key]++
	return l.limits[key] <= l.allowed
}

// Release stops counting a request that Acquire counted for key.
func (l *Limiter) Release(key string) {
	l.m.Lock()
	defer l.m.Unlock()
	l.limits[key]--
	if l.limits[key] == 0 {
		delete(l.limits, key)
	}
}
