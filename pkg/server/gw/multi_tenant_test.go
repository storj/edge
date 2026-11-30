// Copyright (C) 2022 Storj Labs, Inc.
// See LICENSE for copying information.

package gw

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"storj.io/edge/pkg/server/middleware"
	"storj.io/gateway/api/objectlayer"
	"storj.io/minio/cmd/logger"
	"storj.io/uplink"
)

func TestGetUserAgent(t *testing.T) {
	withUserAgent := func(userAgent string) context.Context {
		return (&middleware.RequestLog{UserAgent: userAgent}).WithContext(context.Background())
	}
	// ignore bad user agents
	require.Equal(t, "Gateway-MT/0.0.0", getUserAgent(withUserAgent("Test/1.0 S3 Browser 9.5.5 https://s3browser.com")))
	// preserve good user agents
	require.Equal(t, "Test/1.0 S3-Browser/9.5.5 (https://s3browser.com) Gateway-MT/0.0.0",
		getUserAgent(withUserAgent("Test/1.0 S3-Browser/9.5.5 (https://s3browser.com)")))
}

// TestLogErrors checks that the layer records a request that minio's handlers serve, and leaves
// one that gateway's api package serves to edge's RequestInfo.
func TestLogErrors(t *testing.T) {
	layer := &MultiTenancyLayer{nil, nil, nil, nil, uplink.Config{}}
	tests := []struct {
		input    error
		expected string
	}{
		{context.Canceled, context.Canceled.Error()},
		{objectlayer.BucketNotEmpty{}, objectlayer.BucketNotEmpty{}.Error()},
		{uplink.ErrBucketNameInvalid, uplink.ErrBucketNameInvalid.Error()},
		{errors.New("unexpected error"), "unexpected error"},
		// Errors can include untrusted input, such as object keys.
		{errors.New("bad-key-\xff\xfe"), "bad-key-\ufffd"},
	}
	for i, tc := range tests {
		log := &middleware.RequestLog{API: "unknown"}
		ctx := logger.SetReqInfo(log.WithContext(context.Background()), &logger.ReqInfo{
			API: "GetObject", BucketName: "bucket", ObjectName: "key", RequestID: "ID",
		})
		require.Error(t, layer.log(ctx, tc.input))
		require.Equal(t, tc.expected, log.ErrorMessage, i)
		require.Equal(t, "GetObject", log.API, i)
		require.Equal(t, "bucket", log.BucketName, i)
		require.Equal(t, "key", log.ObjectName, i)
		require.Equal(t, "ID", log.RequestID, i)
	}

	log := &middleware.RequestLog{API: "unknown"}
	require.Error(t, layer.log(log.WithContext(context.Background()), errors.New("unexpected error")))
	require.Empty(t, log.ErrorMessage)
	require.Equal(t, "unknown", log.API)
}

func TestInvalidAccessGrant(t *testing.T) {
	layer := &MultiTenancyLayer{nil, nil, nil, nil, uplink.Config{}}
	_, err := layer.ListBuckets(context.Background())
	require.ErrorIs(t, err, ErrAccessKeyEmpty)
}
