// Copyright (C) 2026 Storj Labs, Inc.
// See LICENSE for copying information.

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRequestLogFromContext(t *testing.T) {
	_, ok := RequestLogFromContext(context.Background())
	require.False(t, ok)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Header.Set("User-Agent", "Partner/1.0")
	log, r := withRequestLog(r)
	require.Equal(t, "unknown", log.API)
	require.Equal(t, "Partner/1.0", log.UserAgent)

	got, ok := RequestLogFromContext(r.Context())
	require.True(t, ok)
	require.Same(t, log, got)

	// A request that has one keeps it.
	again, _ := withRequestLog(r)
	require.Same(t, log, again)
}
