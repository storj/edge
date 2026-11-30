// Copyright (C) 2026 Storj Labs, Inc.
// See LICENSE for copying information.

package gw

import (
	"context"
	"strings"

	"storj.io/edge/pkg/server/middleware"
	"storj.io/minio/cmd/logger"
)

// recordMinioRequest fills in the request's middleware.RequestLog from the ReqInfo that minio's
// handlers put in ctx, which the middleware can't see because minio's handlers make it in a context
// of their own, and records err. It goes with minio's handlers. gateway's api package tells edge's
// RequestInfo instead, and leaves no ReqInfo for this to find.
func recordMinioRequest(ctx context.Context, err error) {
	log, ok := middleware.RequestLogFromContext(ctx)
	if !ok {
		mon.Event("multi_tenant_layer_error_not_logged")
		return
	}
	reqInfo := logger.GetReqInfo(ctx)
	// GetReqInfo returns an empty ReqInfo for a context without one.
	if reqInfo.API == "" {
		return
	}

	log.API = reqInfo.API
	log.BucketName = reqInfo.BucketName
	log.ObjectName = reqInfo.ObjectName
	log.RequestID = reqInfo.RequestID
	if err != nil {
		log.ErrorMessage = strings.ToValidUTF8(err.Error(), "�")
	}
}
