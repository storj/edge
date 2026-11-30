// Copyright (C) 2022 Storj Labs, Inc.
// See LICENSE for copying information.

package minio

import (
	"net/http"

	"github.com/gorilla/mux"

	"storj.io/edge/pkg/server/gw"
	"storj.io/gateway/miniogw/minioobjectlayer"
	"storj.io/minio/cmd"
	"storj.io/minio/cmd/logger"
	"storj.io/minio/pkg/bucket/policy"
)

// newListBucketsWithAttributionHandler implements GET operation, returning a
// list of all buckets with attribution owned by the authenticated/authorized
// sender of the request.
func newListBucketsWithAttributionHandler(layer *gw.MultiTenancyLayer, handlers *cmd.ObjectAPIHandlers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		defer mon.Task()(&ctx)(nil)

		ctx = cmd.NewContext(r, w, "ListBucketsWithAttribution")

		defer logger.AuditLog(ctx, w, r, nil)

		if _, _, s3Error := handlers.CheckRequestAuthTypeCredential(ctx, r, policy.ListAllMyBucketsAction, "", ""); s3Error != cmd.ErrNone {
			cmd.WriteErrorResponse(ctx, w, cmd.GetAPIError(s3Error), r.URL, false)
			return
		}

		buckets, err := layer.ListBucketsWithAttribution(ctx)
		if err != nil {
			cmd.WriteErrorResponse(ctx, w, cmd.ToAPIError(ctx, minioobjectlayer.ToMinioError(err)), r.URL, false)
			return
		}

		response := generateListBucketsWithAttributionResponse(buckets)

		encodedSuccessResponse, err := cmd.EncodeResponse(response)
		if err != nil {
			cmd.WriteErrorResponse(ctx, w, cmd.ToAPIError(ctx, err), r.URL, false)
			return
		}

		cmd.WriteSuccessResponseXML(w, encodedSuccessResponse)
	}
}

func newGetBucketLocationHandler(layer *gw.MultiTenancyLayer, handlers *cmd.ObjectAPIHandlers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		defer mon.Task()(&ctx)(nil)

		ctx = cmd.NewContext(r, w, "GetBucketLocation")

		defer logger.AuditLog(ctx, w, r, nil)

		vars := mux.Vars(r)
		bucket := vars["bucket"]

		if _, _, s3Error := handlers.CheckRequestAuthTypeCredential(ctx, r, policy.GetBucketLocationAction, bucket, ""); s3Error != cmd.ErrNone {
			cmd.WriteErrorResponse(ctx, w, cmd.GetAPIError(s3Error), r.URL, false)
			return
		}

		location, err := layer.GetBucketLocation(ctx, bucket)
		if err != nil {
			cmd.WriteErrorResponse(ctx, w, cmd.ToAPIError(ctx, minioobjectlayer.ToMinioError(err)), r.URL, false)
			return
		}

		encodedSuccessResponse, err := cmd.EncodeResponse(cmd.LocationResponse{
			Location: location,
		})
		if err != nil {
			cmd.WriteErrorResponse(ctx, w, cmd.ToAPIError(ctx, err), r.URL, false)
			return
		}

		cmd.WriteSuccessResponseXML(w, encodedSuccessResponse)
	}
}

// newListLicensesHandler implements GET operation, returning license information
// for the specified bucket and license type.
func newListLicensesHandler(layer *gw.MultiTenancyLayer, handlers *cmd.ObjectAPIHandlers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		defer mon.Task()(&ctx)(nil)

		ctx = cmd.NewContext(r, w, "ListLicenses")

		defer logger.AuditLog(ctx, w, r, nil)

		bucket := r.URL.Query().Get("bucket")
		licenseType := r.URL.Query().Get("licenseType")

		if _, _, s3Error := handlers.CheckRequestAuthTypeCredential(ctx, r, policy.GetBucketLocationAction, bucket, ""); s3Error != cmd.ErrNone {
			cmd.WriteErrorResponse(ctx, w, cmd.GetAPIError(s3Error), r.URL, false)
			return
		}

		licenses, err := layer.ListLicenses(ctx, bucket, licenseType)
		if err != nil {
			cmd.WriteErrorResponse(ctx, w, cmd.ToAPIError(ctx, minioobjectlayer.ToMinioError(err)), r.URL, false)
			return
		}

		response := generateListLicensesResponse(licenses)

		encodedSuccessResponse, err := cmd.EncodeResponse(response)
		if err != nil {
			cmd.WriteErrorResponse(ctx, w, cmd.ToAPIError(ctx, err), r.URL, false)
			return
		}

		cmd.WriteSuccessResponseXML(w, encodedSuccessResponse)
	}
}
