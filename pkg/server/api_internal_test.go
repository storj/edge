// Copyright (C) 2026 Storj Labs, Inc.
// See LICENSE for copying information.

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amwolff/awsig"
	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/gorilla/mux"
	"github.com/spacemonkeygo/monkit/v3"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"storj.io/common/testcontext"
	"storj.io/edge/pkg/auth/authdb"
	"storj.io/edge/pkg/authclient"
	"storj.io/edge/pkg/server/middleware"
	"storj.io/gateway/api"
	"storj.io/gateway/api/apierr"
	"storj.io/gateway/api/objectlayer"
)

func TestSlowDownRetryAfter(t *testing.T) {
	// t.Setenv restores the variable after the test, which os.Unsetenv doesn't.
	t.Setenv("STORJ_MINIO_RETRY_AFTER", "")
	require.NoError(t, os.Unsetenv("STORJ_MINIO_RETRY_AFTER"))
	retryAfter, err := slowDownRetryAfter()
	require.NoError(t, err)
	require.Equal(t, 12*time.Second, retryAfter)

	t.Setenv("STORJ_MINIO_RETRY_AFTER", "30")
	retryAfter, err = slowDownRetryAfter()
	require.NoError(t, err)
	require.Equal(t, 30*time.Second, retryAfter)

	for _, value := range []string{"", "1.5", "Wed, 21 Oct 2015 07:28:00 GMT"} {
		t.Setenv("STORJ_MINIO_RETRY_AFTER", value)
		_, err = slowDownRetryAfter()
		require.Error(t, err, value)
	}
}

// TestAPIFillsInLog checks that a request that fails before reaching the object layer is logged
// with its operation, bucket, object and error.
func TestAPIFillsInLog(t *testing.T) {
	router := mux.NewRouter()
	router.Use(withAPIRequest)
	// authclient refuses the malformed access key without asking authservice.
	require.NoError(t, registerAPI(zaptest.NewLogger(t), router, nil, authclient.New(authclient.Config{}), apiConfig{ConcurrentAllowed: 1}))

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/bucket/key", nil)
	log := middleware.NewRequestLog(req)
	req = req.WithContext(log.WithContext(req.Context()))
	now := time.Now().UTC()
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/"+now.Format("20060102")+"/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="+strings.Repeat("0", 64))
	req.Header.Set("X-Amz-Date", now.Format("20060102T150405Z"))
	req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	limitStats := monkit.Default.ScopeNamed("storj.io/edge/pkg/server/middleware").FuncNamed("Limit")
	limitFailures := func() (n int64) {
		for _, count := range limitStats.Errors() {
			n += count
		}
		return n
	}
	failuresBefore := limitFailures()

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	// Like middleware.Limiter's Limit, GetObject's task fails without credentials to limit by.
	require.Equal(t, failuresBefore+1, limitFailures())
	require.Equal(t, "GetObject", log.API)
	require.Equal(t, "bucket", log.BucketName)
	require.Equal(t, "key", log.ObjectName)
	require.Equal(t, rec.Header().Get("X-Amz-Request-Id"), log.RequestID)
	require.Equal(t, "InvalidAccessKeyId", log.ErrorCode)
	require.Equal(t, awsig.ErrInvalidAccessKeyID.Error(), log.ErrorMessage)
}

// TestRequestInfoErrorMessage checks that an error that includes untrusted input, such as an object
// key, is recorded as valid UTF-8.
func TestRequestInfoErrorMessage(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/bucket/key", nil)
	log := middleware.NewRequestLog(r)
	requestInfo{}.Failed(r.WithContext(log.WithContext(r.Context())), "NoSuchKey", errors.New("bad-key-\xff\xfe"))
	require.Equal(t, "NoSuchKey", log.ErrorCode)
	require.Equal(t, "bad-key-\ufffd", log.ErrorMessage)
}

func TestCredentialsProvider(t *testing.T) {
	ctx := testcontext.New(t)

	key, err := authdb.NewEncryptionKey()
	require.NoError(t, err)
	known := key.ToBase32()
	key, err = authdb.NewEncryptionKey()
	require.NoError(t, err)
	unknown := key.ToBase32()
	key, err = authdb.NewEncryptionKey()
	require.NoError(t, err)
	unavailable := key.ToBase32()

	authService := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/access/" + known:
			_, _ = w.Write([]byte(`{"secret_key":"secret","access_grant":"grant","public_project_id":"project"}`))
		case "/v1/access/" + unavailable:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer authService.Close()

	provider := credentialsProvider{
		log:        zaptest.NewLogger(t),
		authClient: authclient.New(authclient.Config{BaseURL: authService.URL, Token: "token", Timeout: 5 * time.Second}),
		limiter:    middleware.NewLimiter(1, nil, nil),
		slowDown:   apierr.Response{Code: "SlowDown", HTTPStatusCode: http.StatusTooManyRequests},
	}
	newRequest := func(limited bool) (context.Context, *apiRequest) {
		req := &apiRequest{clientIP: "127.0.0.1", limited: limited}
		return context.WithValue(middleware.WithCredentials(ctx, &req.credentials), apiRequestKey{}, req), req
	}

	t.Run("resolves", func(t *testing.T) {
		reqCtx, req := newRequest(false)
		secret, data, err := provider.Provide(reqCtx, known)
		require.NoError(t, err)
		require.Equal(t, "secret", secret)
		require.Equal(t, api.AuthData{AccessKeyID: known}, data)

		// Middleware reading the request's credentials sees what Provide resolved.
		credentials := middleware.GetAccess(reqCtx)
		require.Same(t, &req.credentials, credentials)
		require.Equal(t, known, credentials.AccessKey)
		require.Equal(t, "grant", credentials.AccessGrant)
		require.Equal(t, "project", credentials.PublicProjectID)
	})

	t.Run("unknown access key", func(t *testing.T) {
		reqCtx, req := newRequest(false)
		_, _, err := provider.Provide(reqCtx, unknown)
		require.ErrorIs(t, err, awsig.ErrInvalidAccessKeyID)
		require.Error(t, req.credentials.Error)
		require.Empty(t, req.credentials.AccessKey)
	})

	t.Run("authservice failure", func(t *testing.T) {
		reqCtx, req := newRequest(false)
		_, _, err := provider.Provide(reqCtx, unavailable)
		require.ErrorIs(t, err, req.credentials.Error)
		require.NotErrorIs(t, err, awsig.ErrInvalidAccessKeyID)
	})

	t.Run("unprepared request", func(t *testing.T) {
		_, _, err := provider.Provide(ctx, known)
		require.True(t, Error.Has(err))
	})

	t.Run("limits per credential", func(t *testing.T) {
		firstCtx, first := newRequest(true)
		_, _, err := provider.Provide(firstCtx, known)
		require.NoError(t, err)
		require.True(t, first.counted)

		// Verifying the same request again doesn't take another slot.
		_, _, err = provider.Provide(firstCtx, known)
		require.NoError(t, err)

		secondCtx, second := newRequest(true)
		_, _, err = provider.Provide(secondCtx, known)
		var resp apierr.Response
		require.ErrorAs(t, err, &resp)
		require.Equal(t, "SlowDown", resp.Code)
		// Like middleware.Limiter, a request that's turned away counts until it's answered.
		require.True(t, second.counted)
		provider.limiter.Release(second.limitKey)

		// Operations that aren't limited don't need a slot.
		unlimitedCtx, _ := newRequest(false)
		_, _, err = provider.Provide(unlimitedCtx, known)
		require.NoError(t, err)

		provider.limiter.Release(first.limitKey)
		thirdCtx, third := newRequest(true)
		_, _, err = provider.Provide(thirdCtx, known)
		require.NoError(t, err)
		provider.limiter.Release(third.limitKey)
	})
}

// slowObject is the object whose GetObject waits in slowLayer.
const slowObject = "slow"

// slowLayer is an object layer whose GetObject of slowObject signals started and waits until
// finish is closed. It has no objects or buckets.
type slowLayer struct {
	objectlayer.ObjectLayer
	started chan struct{}
	finish  chan struct{}
}

func (l slowLayer) GetObjectNInfo(ctx context.Context, bucket, object string, _ *objectlayer.HTTPRangeSpec, _ http.Header, _ objectlayer.LockType, _ objectlayer.ObjectOptions) (*objectlayer.GetObjectReader, error) {
	if object == slowObject {
		l.started <- struct{}{}
		<-l.finish
	}
	return nil, objectlayer.ObjectNotFound{Bucket: bucket, Object: object}
}

func (l slowLayer) GetBucketLocation(ctx context.Context, bucket string) (string, error) {
	return "", objectlayer.BucketNotFound{Bucket: bucket}
}

// TestAPILimitsPerCredential checks the per-credential limit of signed requests through the
// API's handlers.
func TestAPILimitsPerCredential(t *testing.T) {
	ctx := testcontext.New(t)
	t.Setenv("STORJ_MINIO_RETRY_AFTER", "5")

	type credential struct{ accessKey, secretKey string }
	newCredential := func(secretKey string) credential {
		key, err := authdb.NewEncryptionKey()
		require.NoError(t, err)
		return credential{accessKey: key.ToBase32(), secretKey: secretKey}
	}
	first, second := newCredential("first secret"), newCredential("second secret")

	authService := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, c := range []credential{first, second} {
			if r.URL.Path == "/v1/access/"+c.accessKey {
				// The limit is per public project ID, so each credential gets its own.
				_, _ = fmt.Fprintf(w, `{"secret_key":%q,"access_grant":"grant","public_project_id":%q}`, c.secretKey, c.accessKey)
				return
			}
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authService.Close()

	layer := slowLayer{started: make(chan struct{}), finish: make(chan struct{})}
	// Releasing it in a defer too lets a failing check end the test instead of leaving the
	// slow GetObject waiting.
	finish := sync.OnceFunc(func() { close(layer.finish) })
	defer finish()
	router := mux.NewRouter()
	router.Use(withAPIRequest)
	authClient := authclient.New(authclient.Config{BaseURL: authService.URL, Token: "token", Timeout: 5 * time.Second})
	require.NoError(t, registerAPI(zaptest.NewLogger(t), router, layer, authClient, apiConfig{ConcurrentAllowed: 1}))

	signed := func(method, path string, c credential) *http.Request {
		const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		req := httptest.NewRequestWithContext(ctx, method, "http://localhost"+path, nil)
		req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
		require.NoError(t, v4.NewSigner().SignHTTP(ctx, aws.Credentials{AccessKeyID: c.accessKey, SecretAccessKey: c.secretKey}, req, emptySHA256, "s3", "us-east-1", time.Now()))
		return req
	}
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	limitStats := monkit.Default.ScopeNamed("storj.io/edge/pkg/server/middleware").FuncNamed("Limit")
	successesBefore := limitStats.Success()

	slow := signed(http.MethodGet, "/bucket/"+slowObject, first)
	slowDone := make(chan *httptest.ResponseRecorder, 1)
	ctx.Go(func() error {
		slowDone <- serve(slow)
		return nil
	})
	<-layer.started

	// The first credential's only slot is taken, so its next GetObject is turned away.
	rec := serve(signed(http.MethodGet, "/bucket/key", first))
	require.Equal(t, http.StatusTooManyRequests, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "<Code>SlowDown</Code>")
	require.Equal(t, "5", rec.Header().Get("Retry-After"))

	// Another credential, and an operation that isn't limited, aren't affected.
	rec = serve(signed(http.MethodGet, "/bucket/key", second))
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	rec = serve(signed(http.MethodHead, "/bucket", first))
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	finish()
	slowRec := <-slowDone
	require.Equal(t, http.StatusNotFound, slowRec.Code, slowRec.Body.String())

	// The slow GetObject released its slot when it finished.
	rec = serve(signed(http.MethodGet, "/bucket/key", first))
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	// Each GetObject ran under the Limit task, and HeadBucket didn't.
	require.Equal(t, successesBefore+4, limitStats.Success())
}
