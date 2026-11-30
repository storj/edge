// Copyright (C) 2026 Storj Labs, Inc.
// See LICENSE for copying information.

package middleware

import (
	"context"
	"net/http"
)

type requestLogKey struct{}

// RequestLog is what the gateway learns about a request, for its log line, event, access log and
// metrics. The middleware puts it in the request's context before the request is served.
type RequestLog struct {
	// API is the S3 operation, such as GetObject, or "unknown" if the request isn't routed to one.
	API        string
	BucketName string
	ObjectName string
	// RequestID is the request's x-amz-request-id, or empty if it wasn't served as an S3 request.
	RequestID string
	UserAgent string
	// ErrorCode is the code of the request's error response, such as NoSuchKey.
	ErrorCode string
	// ErrorMessage is the message of the error that the request failed with. It's valid UTF-8,
	// since it can include untrusted input such as object keys, and logs and events expect UTF-8.
	ErrorMessage string
}

// NewRequestLog returns a new RequestLog for r.
func NewRequestLog(r *http.Request) *RequestLog {
	return &RequestLog{API: "unknown", UserAgent: r.UserAgent()}
}

// WithContext returns a copy of ctx with log.
func (log *RequestLog) WithContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestLogKey{}, log)
}

// RequestLogFromContext returns the RequestLog in ctx.
func RequestLogFromContext(ctx context.Context) (*RequestLog, bool) {
	log, ok := ctx.Value(requestLogKey{}).(*RequestLog)
	return log, ok
}

// withRequestLog returns r's RequestLog, with r, or a new one with r carrying it if r has none.
func withRequestLog(r *http.Request) (*RequestLog, *http.Request) {
	if log, ok := RequestLogFromContext(r.Context()); ok {
		return log, r
	}
	log := NewRequestLog(r)
	return log, r.WithContext(log.WithContext(r.Context()))
}
