// Copyright (C) 2026 Storj Labs, Inc.
// See LICENSE for copying information.

package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/amwolff/awsig"
	"github.com/gorilla/mux"
	"go.uber.org/zap"

	"storj.io/edge/pkg/authclient"
	"storj.io/edge/pkg/errdata"
	"storj.io/edge/pkg/httpserver"
	"storj.io/edge/pkg/server/middleware"
	"storj.io/gateway/api"
	"storj.io/gateway/api/apierr"
	"storj.io/gateway/api/objectlayer"
)

const defaultSlowDownRetryAfter = 12 * time.Second

var corsAllowedMethods = []string{
	http.MethodGet,
	http.MethodPut,
	http.MethodHead,
	http.MethodPost,
	http.MethodDelete,
	http.MethodOptions,
	http.MethodPatch,
}

// limitedOperations are the operations whose concurrency is limited per credential.
var limitedOperations = []string{"GetObject", "PutObject", "UploadPart", "PostObject"}

// apiConfig configures registerAPI.
type apiConfig struct {
	Domains            []string
	CORSAllowedOrigins []string
	ConcurrentAllowed  uint
}

// registerAPI registers the handlers of gateway's api package on r, instead of minio's. Requests
// must pass through withAPIRequest before reaching them.
func registerAPI(log *zap.Logger, r *mux.Router, layer objectlayer.ObjectLayer, authClient *authclient.AuthClient, config apiConfig) error {
	retryAfter, err := slowDownRetryAfter()
	if err != nil {
		return err
	}

	limiter := middleware.NewLimiter(config.ConcurrentAllowed, nil, nil)
	provider := credentialsProvider{
		log:        log,
		authClient: authClient,
		limiter:    limiter,
		slowDown: apierr.Response{
			Code:           "SlowDown",
			Description:    fmt.Sprintf("Only %d concurrent uploads or downloads are allowed per credential", config.ConcurrentAllowed),
			HTTPStatusCode: http.StatusTooManyRequests,
		},
	}

	// The limit is per credential, which is only known once the signature is verified, so the
	// operation is marked here and credentialsProvider counts the request. Unlike in
	// middleware.Limiter, requests whose credentials don't resolve aren't counted. The task is
	// reported like Limit's, failing when there's no key to limit by.
	limit := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req, ok := r.Context().Value(apiRequestKey{}).(*apiRequest)
			if !ok || !slices.Contains(limitedOperations, api.Operation(r)) {
				next.ServeHTTP(w, r)
				return
			}

			var err error
			ctx := r.Context()
			defer middleware.LimitFunc().Task(&ctx)(&err)

			req.limited = true
			defer func() {
				if req.counted {
					limiter.Release(req.limitKey)
				}
			}()
			next.ServeHTTP(w, r)

			err = req.limitErr
			if !req.counted {
				_, err = middleware.LimitKey(&req.credentials)
			}
		})
	}

	api.New(layer, provider, api.Config{
		Domains: config.Domains,
		CORS: &api.CORSConfiguration{Rules: []api.CORSRule{{
			AllowedHeaders: []string{"*"},
			AllowedMethods: corsAllowedMethods,
			AllowedOrigins: config.CORSAllowedOrigins,
			ExposeHeaders:  []string{"*"},
		}}},
		SlowDownRetryAfter: retryAfter,
	}, api.WithLogger(api.NewZapLogger(log)), api.WithRequestInfo(requestInfo{}), api.WithMiddleware(limit)).RegisterHandlers(r)
	return nil
}

// apiRequestKey is the context key of a request's *apiRequest.
type apiRequestKey struct{}

// apiRequest is the state of a request that credentialsProvider needs, since Provide only gets
// the request's context.
type apiRequest struct {
	clientIP    string
	credentials middleware.Credentials
	// limited is set for the operations limited per credential. counted is set once the
	// limiter counts the request under limitKey, and limitErr is why LimitKey couldn't give one.
	limited  bool
	counted  bool
	limitKey string
	limitErr error
}

// withAPIRequest prepares requests for the handlers of gateway's api package, in place of
// middleware.AccessKey. It gives them empty credentials that credentialsProvider fills in, so
// the middleware it wraps can read them once the request is handled.
func withAPIRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := &apiRequest{clientIP: httpserver.ClientIP(r)}
		ctx := middleware.WithCredentials(r.Context(), &req.credentials)
		ctx = context.WithValue(ctx, apiRequestKey{}, req)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requestInfo records what gateway's api package learns about each request in its
// middleware.RequestLog.
type requestInfo struct{}

// Started implements api.RequestInfo.
func (requestInfo) Started(r *http.Request, requestID string) {
	if log, ok := middleware.RequestLogFromContext(r.Context()); ok {
		log.RequestID = requestID
	}
}

// Routed implements api.RequestInfo.
func (requestInfo) Routed(r *http.Request, details api.RequestDetails) {
	if log, ok := middleware.RequestLogFromContext(r.Context()); ok {
		log.API, log.BucketName, log.ObjectName = details.Operation, details.Bucket, details.Object
	}
}

// Failed implements api.RequestInfo.
func (requestInfo) Failed(r *http.Request, errorCode string, err error) {
	if log, ok := middleware.RequestLogFromContext(r.Context()); ok {
		log.ErrorCode = errorCode
		if err != nil {
			log.ErrorMessage = strings.ToValidUTF8(err.Error(), "�")
		}
	}
}

// slowDownRetryAfter returns the seconds in STORJ_MINIO_RETRY_AFTER, which minio's handlers also
// read, or defaultSlowDownRetryAfter if it isn't set.
func slowDownRetryAfter() (time.Duration, error) {
	value, ok := os.LookupEnv("STORJ_MINIO_RETRY_AFTER")
	if !ok {
		return defaultSlowDownRetryAfter, nil
	}
	seconds, err := strconv.Atoi(value)
	if err != nil {
		return 0, Error.New("STORJ_MINIO_RETRY_AFTER must be whole seconds, not %q", value)
	}
	return time.Duration(seconds) * time.Second, nil
}

// credentialsProvider resolves access keys with authservice for gateway's api package.
type credentialsProvider struct {
	log        *zap.Logger
	authClient *authclient.AuthClient
	limiter    *middleware.Limiter
	slowDown   apierr.Response
}

// Provide implements awsig.CredentialsProvider.
func (p credentialsProvider) Provide(ctx context.Context, accessKeyID string) (string, api.AuthData, error) {
	req, ok := ctx.Value(apiRequestKey{}).(*apiRequest)
	if !ok {
		return "", api.AuthData{}, Error.New("request wasn't prepared by withAPIRequest")
	}

	req.credentials = middleware.ResolveCredentials(ctx, p.log, p.authClient, accessKeyID, req.clientIP)
	if err := req.credentials.Error; err != nil {
		// authclient answers 400 for a malformed access key and authservice 401 for an unknown one.
		switch errdata.GetStatus(err, http.StatusOK) {
		case http.StatusBadRequest, http.StatusUnauthorized:
			return "", api.AuthData{}, awsig.ErrInvalidAccessKeyID
		}
		return "", api.AuthData{}, err
	}

	if req.limited && !req.counted {
		key, err := middleware.LimitKey(&req.credentials)
		if err != nil {
			// Resolved credentials without a usable key share one limit, as in
			// middleware.Limiter. The object layer refuses their access grant.
			key = ""
		}
		req.counted, req.limitKey, req.limitErr = true, key, err
		if !p.limiter.Acquire(key) {
			return "", api.AuthData{}, p.slowDown
		}
	}

	return req.credentials.SecretKey, api.AuthData{AccessKeyID: accessKeyID}, nil
}
