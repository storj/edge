// Copyright (C) 2022 Storj Labs, Inc.
// See LICENSE for copying information.

package gw

import (
	"context"
	"net/http"

	"github.com/spacemonkeygo/monkit/v3"
	"github.com/zeebo/errs"

	"storj.io/common/identity"
	"storj.io/common/rpc/rpcpool"
	"storj.io/common/signing"
	"storj.io/common/storj"
	"storj.io/common/useragent"
	"storj.io/common/version"
	"storj.io/edge/pkg/server/middleware"
	"storj.io/gateway/api/apierr"
	"storj.io/gateway/api/objectlayer"
	"storj.io/gateway/miniogw"
	"storj.io/gateway/miniogw/minioobjectlayer"
	minio "storj.io/minio/cmd"
	"storj.io/minio/pkg/tags"
	"storj.io/uplink"
	"storj.io/uplink/private/project"
	"storj.io/uplink/private/transport"
)

var (
	mon = monkit.Package()

	gatewayUserAgent = "Gateway-MT/" + version.Build.Version.String()

	// ErrAccessGrant occurs when failing to parse the access grant from the
	// request.
	ErrAccessGrant = errs.Class("access grant")

	// ErrAccessKeyEmpty occurs when no access key could be found in the request.
	ErrAccessKeyEmpty = apierr.Response{
		Code:           "AccessKeyEmpty",
		Description:    "Access key is empty.",
		HTTPStatusCode: http.StatusUnauthorized,
	}
)

// NewMultiTenantLayer initializes and returns new MultiTenancyLayer. A properly
// closed object layer will also close connectionPool.
func NewMultiTenantLayer(gateway *miniogw.Gateway, satelliteConnectionPool *rpcpool.Pool, connectionPool *rpcpool.Pool, config uplink.Config, satelliteIdentities []*identity.FullIdentity) (*MultiTenancyLayer, error) {
	layer, err := gateway.NewObjectLayer()
	if err != nil {
		return nil, err
	}

	signers := make(map[storj.NodeID]signing.Signer, len(satelliteIdentities))
	for _, ident := range satelliteIdentities {
		signers[ident.ID] = signing.SignerFromFullIdentity(ident)
	}

	return &MultiTenancyLayer{
		layer:                   layer,
		satelliteConnectionPool: satelliteConnectionPool,
		connectionPool:          connectionPool,
		satelliteSigners:        signers,
		config:                  config,
	}, nil
}

// MultiTenancyLayer is a multi-tenant object layer that logs responses. It
// serves gateway's api package, and minio's handlers through
// minioobjectlayer.New.
type MultiTenancyLayer struct {
	layer                   minioobjectlayer.ObjectLayer
	satelliteConnectionPool *rpcpool.Pool
	connectionPool          *rpcpool.Pool
	satelliteSigners        map[storj.NodeID]signing.Signer

	config uplink.Config
}

// log records err for a request that minio's handlers serve, see recordMinioRequest, and returns
// it. gateway's api package tells edge's RequestInfo about the error it answers instead.
func (l *MultiTenancyLayer) log(ctx context.Context, err error) error {
	recordMinioRequest(ctx, err)
	return err
}

// Shutdown is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).Shutdown.
func (l *MultiTenancyLayer) Shutdown(ctx context.Context) error {
	return l.log(ctx, errs.Combine(l.connectionPool.Close(), l.satelliteConnectionPool.Close()))
}

// StorageInfo is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).StorageInfo.
func (l *MultiTenancyLayer) StorageInfo(ctx context.Context) (minio.StorageInfo, []error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return minio.StorageInfo{}, []error{err}
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	info, errors := l.layer.StorageInfo(miniogw.WithCredentials(ctx, project, credsInfo))

	for _, err := range errors {
		_ = l.log(ctx, err)
	}

	return info, errors
}

// MakeBucketWithLocation is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).MakeBucketWithLocation.
func (l *MultiTenancyLayer) MakeBucketWithLocation(ctx context.Context, bucket string, opts objectlayer.BucketOptions) error {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	return l.log(ctx, l.layer.MakeBucketWithLocation(miniogw.WithCredentials(ctx, project, credsInfo), bucket, opts))
}

// GetBucketInfo is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetBucketInfo.
func (l *MultiTenancyLayer) GetBucketInfo(ctx context.Context, bucket string) (bucketInfo objectlayer.BucketInfo, err error) {
	creds := getCredentials(ctx)

	// Some S3 (like AWS S3) implementations allow anonymous checks for
	// bucket existence, but we explicitly forbid those and return
	// `objectlayer.NotImplemented`, which seems to be the most appropriate
	// response in this case.
	if creds.AccessGrant == "" {
		return objectlayer.BucketInfo{}, objectlayer.NotImplemented{Message: "GetBucketInfo (anonymous)"}
	}

	project, credsInfo, err := l.parseCredentials(ctx, creds)
	if err != nil {
		return objectlayer.BucketInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	bucketInfo, err = l.layer.GetBucketInfo(miniogw.WithCredentials(ctx, project, credsInfo), bucket)
	return bucketInfo, l.log(ctx, err)
}

// GetBucketLocation is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetBucketLocation.
func (l *MultiTenancyLayer) GetBucketLocation(ctx context.Context, bucketName string) (location string, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return "", err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	location, err = l.layer.GetBucketLocation(miniogw.WithCredentials(ctx, project, credsInfo), bucketName)
	return location, l.log(ctx, err)
}

// GetBucketVersioning retrieves versioning configuration of a bucket.
func (l *MultiTenancyLayer) GetBucketVersioning(ctx context.Context, bucket string) (versioning *objectlayer.Versioning, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	versioning, err = l.layer.GetBucketVersioning(miniogw.WithCredentials(ctx, project, credsInfo), bucket)
	return versioning, l.log(ctx, err)
}

// SetBucketVersioning enables versioning on a bucket.
func (l *MultiTenancyLayer) SetBucketVersioning(ctx context.Context, bucket string, v *objectlayer.Versioning) error {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	err = l.layer.SetBucketVersioning(miniogw.WithCredentials(ctx, project, credsInfo), bucket, v)
	return l.log(ctx, err)
}

// GetBucketTagging is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetBucketTagging.
func (l *MultiTenancyLayer) GetBucketTagging(ctx context.Context, bucket string) (objectlayer.Tags, error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	t, err := l.layer.GetBucketTagging(miniogw.WithCredentials(ctx, project, credsInfo), bucket)
	return t, l.log(ctx, err)
}

// SetBucketTagging is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).SetBucketTagging.
func (l *MultiTenancyLayer) SetBucketTagging(ctx context.Context, bucket string, tags objectlayer.Tags) error {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	err = l.layer.SetBucketTagging(miniogw.WithCredentials(ctx, project, credsInfo), bucket, tags)
	return l.log(ctx, err)
}

// ListBuckets is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).ListBuckets.
func (l *MultiTenancyLayer) ListBuckets(ctx context.Context) (buckets []objectlayer.BucketInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	buckets, err = l.layer.ListBuckets(miniogw.WithCredentials(ctx, project, credsInfo))
	return buckets, l.log(ctx, err)
}

// ListBucketsWithAttribution is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).ListBucketsWithAttribution.
func (l *MultiTenancyLayer) ListBucketsWithAttribution(ctx context.Context) (buckets []objectlayer.BucketWithAttributionInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	buckets, err = l.layer.ListBucketsWithAttribution(miniogw.WithCredentials(ctx, project, credsInfo))
	return buckets, l.log(ctx, err)
}

// ListLicenses is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).ListLicenses.
func (l *MultiTenancyLayer) ListLicenses(ctx context.Context, bucketName, licenseType string) (licenses []objectlayer.License, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	licenses, err = l.layer.ListLicenses(miniogw.WithCredentials(ctx, project, credsInfo), bucketName, licenseType)
	return licenses, l.log(ctx, err)
}

// DeleteBucket is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).DeleteBucket.
func (l *MultiTenancyLayer) DeleteBucket(ctx context.Context, bucket string, forceDelete bool) error {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	return l.log(ctx, l.layer.DeleteBucket(miniogw.WithCredentials(ctx, project, credsInfo), bucket, forceDelete))
}

// GetObjectLockConfig is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetObjectLockConfig.
func (l *MultiTenancyLayer) GetObjectLockConfig(ctx context.Context, bucket string) (objectLockConfig *objectlayer.ObjectLockConfig, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return &objectlayer.ObjectLockConfig{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	objectLockConfig, err = l.layer.GetObjectLockConfig(miniogw.WithCredentials(ctx, project, credsInfo), bucket)
	return objectLockConfig, l.log(ctx, err)
}

// SetObjectLockConfig is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).SetObjectLockConfig.
func (l *MultiTenancyLayer) SetObjectLockConfig(ctx context.Context, bucket string, config *objectlayer.ObjectLockConfig) (err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	return l.log(ctx, l.layer.SetObjectLockConfig(miniogw.WithCredentials(ctx, project, credsInfo), bucket, config))
}

// IsNotificationSupported is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).IsNotificationSupported.
func (l *MultiTenancyLayer) IsNotificationSupported() bool {
	return l.layer.IsNotificationSupported()
}

// GetBucketNotificationConfig is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetBucketNotificationConfig.
func (l *MultiTenancyLayer) GetBucketNotificationConfig(ctx context.Context, bucket string) (config *objectlayer.EventConfig, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	config, err = l.layer.GetBucketNotificationConfig(miniogw.WithCredentials(ctx, project, credsInfo), bucket)
	return config, l.log(ctx, err)
}

// SetBucketNotificationConfig is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).SetBucketNotificationConfig.
func (l *MultiTenancyLayer) SetBucketNotificationConfig(ctx context.Context, bucket string, config *objectlayer.EventConfig) (err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	return l.log(ctx, l.layer.SetBucketNotificationConfig(miniogw.WithCredentials(ctx, project, credsInfo), bucket, config))
}

// GetObjectLegalHold is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetObjectLegalHold.
func (l *MultiTenancyLayer) GetObjectLegalHold(ctx context.Context, bucket, object, version string) (_ *objectlayer.ObjectLegalHold, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	lh, err := l.layer.GetObjectLegalHold(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, version)

	return lh, l.log(ctx, err)
}

// SetObjectLegalHold is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).SetObjectLegalHold.
func (l *MultiTenancyLayer) SetObjectLegalHold(ctx context.Context, bucket, object, version string, lh *objectlayer.ObjectLegalHold) (err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	return l.log(ctx, l.layer.SetObjectLegalHold(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, version, lh))
}

// GetObjectRetention is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetObjectRetention.
func (l *MultiTenancyLayer) GetObjectRetention(ctx context.Context, bucket, object, version string) (_ *objectlayer.ObjectRetention, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	retention, err := l.layer.GetObjectRetention(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, version)

	return retention, l.log(ctx, err)
}

// SetObjectRetention is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).SetObjectRetention.
func (l *MultiTenancyLayer) SetObjectRetention(ctx context.Context, bucket, object, version string, r objectlayer.ObjectOptions) (err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	return l.log(ctx, l.layer.SetObjectRetention(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, version, r))
}

// ListObjects is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).ListObjects.
func (l *MultiTenancyLayer) ListObjects(ctx context.Context, bucket, prefix, marker, delimiter string, maxKeys int) (result objectlayer.ListObjectsInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ListObjectsInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	result, err = l.layer.ListObjects(miniogw.WithCredentials(ctx, project, credsInfo), bucket, prefix, marker, delimiter, maxKeys)
	return result, l.log(ctx, err)
}

// ListObjectsV2 is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).ListObjectsV2.
func (l *MultiTenancyLayer) ListObjectsV2(ctx context.Context, bucket, prefix, continuationToken, delimiter string, maxKeys int, fetchOwner bool, startAfter string) (result objectlayer.ListObjectsV2Info, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ListObjectsV2Info{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	result, err = l.layer.ListObjectsV2(miniogw.WithCredentials(ctx, project, credsInfo), bucket, prefix, continuationToken, delimiter, maxKeys, fetchOwner, startAfter)
	return result, l.log(ctx, err)
}

// ListObjectVersions returns information about all versions of the objects in a bucket.
func (l *MultiTenancyLayer) ListObjectVersions(ctx context.Context, bucket, prefix, marker, versionMarker, delimiter string, maxKeys int) (result objectlayer.ListObjectVersionsInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ListObjectVersionsInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	result, err = l.layer.ListObjectVersions(miniogw.WithCredentials(ctx, project, credsInfo), bucket, prefix, marker, versionMarker, delimiter, maxKeys)
	return result, l.log(ctx, err)
}

// GetObjectNInfo is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetObjectNInfo.
func (l *MultiTenancyLayer) GetObjectNInfo(ctx context.Context, bucket, object string, rs *objectlayer.HTTPRangeSpec, h http.Header, lockType objectlayer.LockType, opts objectlayer.ObjectOptions) (reader *objectlayer.GetObjectReader, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	reader, err = l.layer.GetObjectNInfo(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, rs, h, lockType, opts)
	if err != nil {
		err = errs.Combine(err, project.Close())
	} else {
		reader.AppendCleanupFunc(func() { _ = project.Close() })
	}

	return reader, l.log(ctx, err)
}

// GetObjectInfo is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetObjectInfo.
func (l *MultiTenancyLayer) GetObjectInfo(ctx context.Context, bucket, object string, opts objectlayer.ObjectOptions) (objInfo objectlayer.ObjectInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ObjectInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	objInfo, err = l.layer.GetObjectInfo(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, opts)
	return objInfo, l.log(ctx, err)
}

// PutObject is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).PutObject.
func (l *MultiTenancyLayer) PutObject(ctx context.Context, bucket, object string, data *objectlayer.PutObjReader, opts objectlayer.ObjectOptions) (objInfo objectlayer.ObjectInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ObjectInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	objInfo, err = l.layer.PutObject(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, data, opts)

	return objInfo, l.log(ctx, err)
}

// CopyObject is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).CopyObject.
func (l *MultiTenancyLayer) CopyObject(ctx context.Context, srcBucket, srcObject, destBucket, destObject string, srcInfo objectlayer.ObjectInfo, srcOpts, destOpts objectlayer.ObjectOptions) (objInfo objectlayer.ObjectInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ObjectInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	objInfo, err = l.layer.CopyObject(miniogw.WithCredentials(ctx, project, credsInfo), srcBucket, srcObject, destBucket, destObject, srcInfo, srcOpts, destOpts)
	return objInfo, l.log(ctx, err)
}

// DeleteObject is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).DeleteObject.
func (l *MultiTenancyLayer) DeleteObject(ctx context.Context, bucket, object string, opts objectlayer.ObjectOptions) (objInfo objectlayer.ObjectInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ObjectInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	objInfo, err = l.layer.DeleteObject(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, opts)
	return objInfo, l.log(ctx, err)
}

// DeleteObjects is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).DeleteObjects.
func (l *MultiTenancyLayer) DeleteObjects(ctx context.Context, bucket string, objects []objectlayer.ObjectToDelete, opts objectlayer.ObjectOptions) (deleted []objectlayer.DeletedObject, deleteErrors []objectlayer.DeleteObjectsError, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	deleted, deleteErrors, err = l.layer.DeleteObjects(miniogw.WithCredentials(ctx, project, credsInfo), bucket, objects, opts)
	return deleted, deleteErrors, l.log(ctx, err)
}

// ListMultipartUploads is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).ListMultipartUploads.
func (l *MultiTenancyLayer) ListMultipartUploads(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, delimiter string, maxUploads int) (result objectlayer.ListMultipartsInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ListMultipartsInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	result, err = l.layer.ListMultipartUploads(miniogw.WithCredentials(ctx, project, credsInfo), bucket, prefix, keyMarker, uploadIDMarker, delimiter, maxUploads)
	return result, l.log(ctx, err)
}

// NewMultipartUpload is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).NewMultipartUpload.
func (l *MultiTenancyLayer) NewMultipartUpload(ctx context.Context, bucket, object string, opts objectlayer.ObjectOptions) (result objectlayer.NewMultipartUploadResult, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.NewMultipartUploadResult{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	result, err = l.layer.NewMultipartUpload(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, opts)
	return result, l.log(ctx, err)
}

// CopyObjectPart is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).CopyObjectPart.
func (l *MultiTenancyLayer) CopyObjectPart(ctx context.Context, srcBucket, srcObject, destBucket, destObject, uploadID string, partID int, startOffset, length int64, srcInfo objectlayer.ObjectInfo, srcOpts, dstOpts objectlayer.ObjectOptions) (info objectlayer.PartInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.PartInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	info, err = l.layer.CopyObjectPart(miniogw.WithCredentials(ctx, project, credsInfo), srcBucket, srcObject, destBucket, destObject, uploadID, partID, startOffset, length, srcInfo, srcOpts, dstOpts)
	return info, l.log(ctx, err)
}

// PutObjectPart is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).PutObjectPart.
func (l *MultiTenancyLayer) PutObjectPart(ctx context.Context, bucket, object, uploadID string, partID int, data *objectlayer.PutObjReader, opts objectlayer.ObjectOptions) (info objectlayer.PartInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.PartInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	info, err = l.layer.PutObjectPart(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, uploadID, partID, data, opts)
	return info, l.log(ctx, err)
}

// ListObjectParts is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).ListObjectParts.
func (l *MultiTenancyLayer) ListObjectParts(ctx context.Context, bucket, object, uploadID string, partNumberMarker int, maxParts int, opts objectlayer.ObjectOptions) (result objectlayer.ListPartsInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ListPartsInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	result, err = l.layer.ListObjectParts(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, uploadID, partNumberMarker, maxParts, opts)
	return result, l.log(ctx, err)
}

// AbortMultipartUpload is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).AbortMultipartUpload.
func (l *MultiTenancyLayer) AbortMultipartUpload(ctx context.Context, bucket, object, uploadID string, opts objectlayer.ObjectOptions) error {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	return l.log(ctx, l.layer.AbortMultipartUpload(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, uploadID, opts))
}

// CompleteMultipartUpload is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).CompleteMultipartUpload.
func (l *MultiTenancyLayer) CompleteMultipartUpload(ctx context.Context, bucket, object, uploadID string, uploadedParts []objectlayer.CompletePart, opts objectlayer.ObjectOptions) (objInfo objectlayer.ObjectInfo, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ObjectInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	objInfo, err = l.layer.CompleteMultipartUpload(miniogw.WithCredentials(ctx, project, credsInfo), bucket, object, uploadID, uploadedParts, opts)
	return objInfo, l.log(ctx, err)
}

// IsTaggingSupported is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).IsTaggingSupported.
func (l *MultiTenancyLayer) IsTaggingSupported() bool {
	return l.layer.IsTaggingSupported()
}

// PutObjectTags is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).PutObjectTags.
func (l *MultiTenancyLayer) PutObjectTags(ctx context.Context, bucketName, objectPath string, tags string, opts objectlayer.ObjectOptions) (objectlayer.ObjectInfo, error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ObjectInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	objInfo, err := l.layer.PutObjectTags(miniogw.WithCredentials(ctx, project, credsInfo), bucketName, objectPath, tags, opts)

	return objInfo, l.log(ctx, err)
}

// GetObjectTags is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).GetObjectTags.
func (l *MultiTenancyLayer) GetObjectTags(ctx context.Context, bucketName, objectPath string, opts objectlayer.ObjectOptions) (t *tags.Tags, err error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return nil, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	t, err = l.layer.GetObjectTags(miniogw.WithCredentials(ctx, project, credsInfo), bucketName, objectPath, opts)
	return t, l.log(ctx, err)
}

// DeleteObjectTags is a multi-tenant wrapping of storj.io/gateway.(*gatewayLayer).DeleteObjectTags.
func (l *MultiTenancyLayer) DeleteObjectTags(ctx context.Context, bucketName, objectPath string, opts objectlayer.ObjectOptions) (objectlayer.ObjectInfo, error) {
	project, credsInfo, err := l.parseCredentials(ctx, getCredentials(ctx))
	if err != nil {
		return objectlayer.ObjectInfo{}, err
	}

	defer func() { err = errs.Combine(err, project.Close()) }()

	objInfo, err := l.layer.DeleteObjectTags(miniogw.WithCredentials(ctx, project, credsInfo), bucketName, objectPath, opts)

	return objInfo, l.log(ctx, err)
}

func getCredentials(ctx context.Context) *middleware.Credentials {
	credentials := middleware.GetAccess(ctx)
	if credentials == nil {
		return &middleware.Credentials{}
	}
	return credentials
}

func (l *MultiTenancyLayer) parseCredentials(ctx context.Context, credentials *middleware.Credentials) (_ *uplink.Project, _ miniogw.CredentialsInfo, err error) {
	defer mon.Task()(&ctx)(&err)

	// this happens when an anonymous request hits the gateway endpoint,
	// e.g. accessing http://localhost:20010 directly.
	if credentials.AccessKey == "" {
		return nil, miniogw.CredentialsInfo{}, ErrAccessKeyEmpty
	}

	access, err := uplink.ParseAccess(credentials.AccessGrant)
	if err != nil {
		return nil, miniogw.CredentialsInfo{}, ErrAccessGrant.Wrap(err)
	}

	project, err := l.setupProject(ctx, access)

	return project, miniogw.CredentialsInfo{
		Access:           access,
		PublicProjectID:  credentials.PublicProjectID,
		ProjectCreatedAt: credentials.ProjectCreatedAt,
	}, err
}

func (l *MultiTenancyLayer) setupProject(ctx context.Context, access *uplink.Access) (_ *uplink.Project, err error) {
	defer mon.Task()(&ctx)(&err)

	config := l.config
	config.UserAgent = getUserAgent(ctx)

	err = transport.SetConnectionPool(ctx, &config, l.connectionPool)
	if err != nil {
		return nil, err
	}

	err = transport.SetSatelliteConnectionPool(ctx, &config, l.satelliteConnectionPool)
	if err != nil {
		return nil, err
	}

	proj, err := config.OpenProject(ctx, access)
	if err != nil {
		return nil, err
	}

	if url, err := storj.ParseNodeURL(access.SatelliteAddress()); err == nil && !url.ID.IsZero() {
		if signer, exists := l.satelliteSigners[url.ID]; exists {
			project.SetSatelliteSigner(proj, signer)
		}
	}

	return proj, nil
}

func getUserAgent(ctx context.Context) string {
	userAgent := gatewayUserAgent
	log, ok := middleware.RequestLogFromContext(ctx)
	if !ok {
		return userAgent
	}

	if log.UserAgent != "" {
		_, err := useragent.ParseEntries([]byte(log.UserAgent))
		if err != nil {
			return userAgent
		}
		userAgent = log.UserAgent + " " + userAgent
	}
	return userAgent
}
