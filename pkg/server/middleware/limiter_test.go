// Copyright (C) 2022 Storj Labs, Inc.
// See LICENSE for copying information.

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zeebo/errs"
	"golang.org/x/sync/errgroup"

	"storj.io/common/grant"
	"storj.io/common/macaroon"
	"storj.io/common/testcontext"
	"storj.io/common/testrand"
	"storj.io/edge/pkg/authclient"
)

const maxConncurrent = 3

func TestNewConcurrentRequestsLimiter(t *testing.T) {
	var next = make(chan struct{})
	var done = make(chan struct{}, maxConncurrent*2*4)
	var allTests = make(chan struct{})
	rateLimiter := NewConcurrentRequestsLimiter(maxConncurrent,
		func(w http.ResponseWriter, r *http.Request) {
			next <- struct{}{} // create in-order results
			http.Error(w, "", http.StatusTooManyRequests)
		},
	)

	// run ratelimiter cleanup until end of test
	ctx := testcontext.New(t)
	defer ctx.Cleanup()

	// make the default HTTP handler return StatusOK after waiting
	handler := rateLimiter.Limit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		next <- struct{}{} // create in-order results
		<-allTests
	}))

	// expect burst number of successes
	creds1 := getCredentials(t, true)
	testWithCredentials(ctx, t, creds1, handler, next, done)
	// expect similar results for a different project
	creds2 := getCredentials(t, true)
	testWithCredentials(ctx, t, creds2, handler, next, done)

	creds3 := getCredentials(t, false)
	testWithCredentials(ctx, t, creds3, handler, next, done)
	// expect similar results for a different macaroon head
	creds4 := getCredentials(t, false)
	testWithCredentials(ctx, t, creds4, handler, next, done)
	close(allTests)

	// wait for previous responses to arrive so we can retest cred1
	for range maxConncurrent * 2 * 4 {
		<-done
	}
	// expect burst number of successes again
	allTests = make(chan struct{})
	testWithCredentials(ctx, t, creds1, handler, next, done)
	testWithCredentials(ctx, t, creds3, handler, next, done)
	close(allTests)
}

func testWithCredentials(ctx *testcontext.Context, t *testing.T, creds *Credentials, handler http.Handler, next, done chan struct{}) {
	// expect maxConncurrent HTTP 200s, then maxConncurrent HTTP 429s
	for x := range maxConncurrent * 2 {
		ctx.Go(func() error {
			responseCode := doRequest(ctx, t, creds, handler)
			if x < maxConncurrent {
				assert.Equal(t, http.StatusOK, responseCode, x)
			} else {
				assert.Equal(t, http.StatusTooManyRequests, responseCode, x)
			}
			done <- struct{}{}
			return nil
		})
		<-next // wait until concurrency middleware has recorded the previous request
	}
}

func doRequest(ctx context.Context, t *testing.T, creds *Credentials, handler http.Handler) int {
	credCtx := context.WithValue(ctx, credentialsCV{}, creds)
	req, err := http.NewRequestWithContext(credCtx, http.MethodGet, "", nil)
	require.NoError(t, err)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr.Code
}

func getCredentials(t *testing.T, includePublicProjectID bool) *Credentials {
	apiKey, err := macaroon.NewAPIKey([]byte("secret"))
	require.NoError(t, err)
	ag := grant.Access{
		SatelliteAddress: "satelliteAddress",
		APIKey:           apiKey,
		EncAccess:        grant.NewEncryptionAccess(),
	}
	grant, err := ag.Serialize()
	require.NoError(t, err)
	credentials := Credentials{
		AccessKey: "accessKey",
		AuthServiceResponse: authclient.AuthServiceResponse{
			AccessGrant: grant,
			SecretKey:   "secretKey",
			Public:      true,
		},
		Error: nil,
	}
	if includePublicProjectID {
		credentials.PublicProjectID = testrand.UUID().String()
	}
	return &credentials
}

func TestLimiterAcquireRelease(t *testing.T) {
	l := NewLimiter(1, nil, nil)

	require.True(t, l.Acquire("a"))
	require.False(t, l.Acquire("a"))
	// Keys are limited separately.
	require.True(t, l.Acquire("b"))

	// The request that was turned away still counts until it's released.
	l.Release("a")
	require.False(t, l.Acquire("a"))
	l.Release("a")
	l.Release("a")
	require.True(t, l.Acquire("a"))

	l.Release("a")
	l.Release("b")
	require.Empty(t, l.limits)
}

func TestLimitWithoutKey(t *testing.T) {
	l := NewLimiter(1,
		func(r *http.Request) (string, error) { return "", errs.New("no key") },
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTooManyRequests) },
	)

	// Requests without a key share one limit, so a second one is turned away while the first
	// is handled.
	var inner int
	handler := l.Limit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		l.Limit(http.HandlerFunc(noopHandler)).ServeHTTP(rec, r)
		inner = rec.Code
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, http.StatusTooManyRequests, inner)
	require.Empty(t, l.limits)
}

func TestLimitKeyMissingGrant(t *testing.T) {
	for _, credentials := range []*Credentials{nil, {AccessKey: "accessKey"}} {
		_, err := LimitKey(credentials)
		require.True(t, ParseV4CredentialError.Has(err), err)
	}
}

func simpleKeyFunc(r *http.Request) (string, error) {
	return strconv.Itoa(r.ProtoMajor), nil
}
func noopHandler(w http.ResponseWriter, r *http.Request) {}

// How quickly can we go through 10 clients with 100 requests, with 10 request
// limits for each?
func benchmarkLimiter(l *Limiter) error {
	var g errgroup.Group
	for i := range 10 {
		g.Go(func() error {
			r := &http.Request{ProtoMajor: i}
			var g2 errgroup.Group
			for range 100 {
				g2.Go(func() error {
					l.Limit(http.HandlerFunc(noopHandler)).ServeHTTP(nil, r)
					return nil
				})
			}
			return g2.Wait()
		})
	}
	return g.Wait()
}
func BenchmarkLimiter(b *testing.B) {
	l := NewLimiter(10, simpleKeyFunc, noopHandler)
	for b.Loop() {
		require.NoError(b, benchmarkLimiter(l))
	}
}
