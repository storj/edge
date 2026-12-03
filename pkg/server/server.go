// Copyright (C) 2021 Storj Labs, Inc.
// See LICENSE for copying information.

package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/mux"
	"github.com/spacemonkeygo/monkit/v3"
	mhttp "github.com/spacemonkeygo/monkit/v3/http"
	"github.com/zeebo/errs"
	"go.uber.org/zap"

	"storj.io/common/errs2"
	"storj.io/common/http/requestid"
	"storj.io/common/rpc/rpcpool"
	"storj.io/common/sync2"
	"storj.io/common/version"
	"storj.io/edge/pkg/accesslogs"
	"storj.io/edge/pkg/authclient"
	"storj.io/edge/pkg/httpserver"
	"storj.io/edge/pkg/minio"
	"storj.io/edge/pkg/server/gw"
	"storj.io/edge/pkg/server/middleware"
	"storj.io/gateway/miniogw"
	"storj.io/minio/cmd"
	"storj.io/uplink"
	"storj.io/uplink/private/transport"
)

var (
	mon = monkit.Package()

	// Error is an error class S3 Gateway http server error.
	Error = errs.Class("gateway")

	minioOnce sync.Once
)

// Peer represents an S3 compatible http server.
//
// Note that Peer relies upon Minio global variables, which are protected by a Sync.Once() construct.
// Once Peer.Run() has been called, new instances of a Peer will not update any configuration used
// by Minio.
type Peer struct {
	log       *zap.Logger
	processor *accesslogs.Processor
	server    *httpserver.Server

	config Config

	closeLayer func(context.Context) error

	// the processor must be closed exactly once: Run closes it when the HTTP
	// server stops, and Close closes it during regular shutdown, whichever
	// comes first.
	closeProcessorOnce sync.Once
	closeProcessorErr  error
	// processorClosed is signaled once closeProcessor has returned.
	processorClosed sync2.Event

	inShutdown atomic.Int32
}

// New returns new instance of an S3 compatible http server.
func New(config Config, log *zap.Logger, corsAllowedOrigins []string,
	authClient *authclient.AuthClient, concurrentAllowed uint) (*Peer, error) {
	r := mux.NewRouter()
	r.SkipClean(true)
	r.UseEncodedPath()

	publicServices := r.PathPrefix("/-/").Subrouter()
	publicServices.HandleFunc("/version", versionInfo)

	if config.EncodeInMemory {
		r.Use(middleware.SetInMemory)
	}

	// Create object API handler

	satelliteConnectionPool := rpcpool.New(rpcpool.Options{
		Name:           "satellite",
		Capacity:       config.SatelliteConnectionPool.Capacity,
		KeyCapacity:    config.SatelliteConnectionPool.KeyCapacity,
		IdleExpiration: config.SatelliteConnectionPool.IdleExpiration,
		MaxLifetime:    config.ConnectionPool.MaxLifetime,
	})

	connectionPool := rpcpool.New(rpcpool.Options{
		Name:           "default",
		Capacity:       config.ConnectionPool.Capacity,
		KeyCapacity:    config.ConnectionPool.KeyCapacity,
		IdleExpiration: config.ConnectionPool.IdleExpiration,
		MaxLifetime:    config.ConnectionPool.MaxLifetime,
	})

	uplinkConfig, err := configureUplinkConfig(config.Client)
	if err != nil {
		return nil, err
	}

	satelliteIdentities, err := config.Client.SatelliteIdentities.LoadIdentities()
	if err != nil {
		return nil, err
	}

	layer, err := gw.NewMultiTenantLayer(miniogw.NewStorjGateway(config.S3Compatibility), satelliteConnectionPool, connectionPool, uplinkConfig, satelliteIdentities)
	if err != nil {
		return nil, err
	}

	if config.DomainName == "" {
		return nil, errs.New("DomainName required but not given")
	}

	domains := config.DomainName
	if config.OptionalDomainName != "" {
		domains = domains + "," + config.OptionalDomainName
	}

	dedupedDomains := deduplicateDomains(domains)

	set := func(value, envName string) {
		err = errs.Combine(err, os.Setenv(envName, value))
	}
	// TODO(sean): can we set globalDomainNames instead?
	set(strings.Join(dedupedDomains, ","), "MINIO_DOMAIN") // MINIO_DOMAIN supports comma-separated domains.
	set("off", "MINIO_BROWSER")
	set("dummy-key-to-satisfy-minio", "MINIO_ACCESS_KEY")
	set("dummy-key-to-satisfy-minio", "MINIO_SECRET_KEY")
	if err != nil {
		return nil, err
	}

	if config.NewAPI {
		if err := registerAPI(log, r, layer, authClient, apiConfig{
			Domains:            dedupedDomains,
			CORSAllowedOrigins: corsAllowedOrigins,
			ConcurrentAllowed:  concurrentAllowed,
		}); err != nil {
			return nil, err
		}
	} else {
		minio.RegisterAPIRouter(r, layer, dedupedDomains, concurrentAllowed, corsAllowedOrigins)
	}

	processor := accesslogs.NewProcessor(log, config.AccessLogsProcessor)
	accessLogsConfigs, err := middleware.ParseAccessLogConfig(log, config.ServerAccessLogging)
	if err != nil {
		return nil, err
	}

	r.Use(requestid.AddToContext)
	r.Use(func(handler http.Handler) http.Handler {
		return mhttp.TraceHandler(handler, mon, config.TracingAnnotations...)
	})
	if config.TracingHostRegex != "" {
		traceHostRegex, err := regexp.Compile(config.TracingHostRegex)
		if err != nil {
			return nil, err
		}
		r.Use(middleware.TraceHost(traceHostRegex))
	}
	r.Use(middleware.NewMetrics("gmt"))
	if config.NewAPI {
		r.Use(withAPIRequest)
	} else {
		r.Use(middleware.AccessKey(authClient, log))
	}
	r.Use(middleware.CollectEvent)
	r.Use(middleware.AccessLog(log, processor, accessLogsConfigs))

	// minio's global handlers check requests for minio's handlers.
	if !config.NewAPI {
		for i, m := range cmd.GlobalHandlers {
			r.Use(middleware.MonitorMinioGlobalHandler(i, m))
		}
	}

	// we deliberately don't log paths for this service because they have
	// sensitive information. Note that middleware.AccessKey is chained before
	// so we can use encrypted credentials while logging requests/responses.
	r.Use(middleware.NewLogRequests(log, config.InsecureLogAll))
	r.Use(middleware.NewLogResponses(log, config.InsecureLogAll))

	var handler http.Handler = minio.CriticalErrorHandler{Handler: minio.CorsHandler(corsAllowedOrigins)(r)}

	var tlsConfig *httpserver.TLSConfig
	if !config.InsecureDisableTLS {
		tlsConfig = &httpserver.TLSConfig{
			CertDir:                  config.CertDir,
			CertMagic:                config.CertMagic.Enabled,
			CertMagicKeyFile:         config.CertMagic.KeyFile,
			CertMagicStorageProvider: config.CertMagic.StorageProvider,
			CertMagicDNSProvider:     config.CertMagic.DNSProvider,
			CertMagicDNSChallengeWithGCloudDNSProject: config.CertMagic.Project,
			CertMagicDNSChallengeOverrideDomain:       config.CertMagic.ChallengeOverrideDomain,
			CertMagicAWSRegion:                        config.CertMagic.AWSRegion,
			CertMagicAWSAccessKeyID:                   config.CertMagic.AWSAccessKeyID,
			CertMagicAWSSecretAccessKey:               config.CertMagic.AWSSecretAccessKey,
			CertMagicAWSEndpoint:                      config.CertMagic.AWSEndpoint,
			CertMagicRoute53HostedZoneID:              config.CertMagic.Route53HostedZoneID,
			CertMagicEmail:                            config.CertMagic.Email,
			CertMagicStaging:                          config.CertMagic.Staging,
			CertMagicBucket:                           config.CertMagic.Bucket,
			CertMagicPublicURLs:                       strings.Split(config.DomainName, ","),
			CertMagicAsyncPublicURLs:                  strings.Split(config.OptionalDomainName, ","),
		}
	}

	server, err := httpserver.New(log, handler, nil, httpserver.Config{
		Address:            config.Server.Address,
		AddressTLS:         config.Server.AddressTLS,
		ProxyAddressTLS:    config.Server.ProxyAddressTLS,
		TLSConfig:          tlsConfig,
		DisableHTTP2:       config.DisableHTTP2,
		TrafficLogging:     false, // gateway-mt has its own logging middleware for this
		StartupCheckConfig: httpserver.StartupCheckConfig(config.StartupCheck),
		IdleTimeout:        config.IdleTimeout,
	})
	if err != nil {
		return nil, err
	}

	peer := Peer{
		log:        log,
		processor:  processor,
		server:     server,
		config:     config,
		closeLayer: layer.Shutdown,
	}
	publicServices.HandleFunc("/health", peer.healthCheck)
	return &peer, nil
}

// deduplicateDomains removes duplicate domains, as well as naively strips any
// wildcard prefix. e.g. "gateway.local,*.gateway.local" would return just
// "gateway.local". These are used by minio.RegisterAPIRouter().
func deduplicateDomains(domains string) (result []string) {
	dedupedDomains := make(map[string]struct{})
	for domain := range strings.SplitSeq(domains, ",") {
		dedupedDomains[strings.TrimPrefix(domain, "*.")] = struct{}{}
	}
	for domain := range dedupedDomains {
		result = append(result, domain)
	}
	return result
}

// configureUplinkConfig configures new uplink.Config using clientConfig.
func configureUplinkConfig(clientConfig ClientConfig) (uplink.Config, error) {
	clientCertPEM, clientKeyPEM, err := clientConfig.Identity.LoadPEMs()
	if err != nil {
		return uplink.Config{}, err
	}
	ret := uplink.Config{
		ChainPEM: clientCertPEM,
		KeyPEM:   clientKeyPEM,
	}

	transport.SetMaximumBufferSize(&ret, clientConfig.MaximumBufferSize.Int())

	return ret, nil
}

func (s *Peer) healthCheck(w http.ResponseWriter, r *http.Request) {
	// TODO: should this function do any tests to confirm the server is operational before returning a 200?
	// this function should be low-effort, in the sense that the load balancer is going to be hitting it regularly.
	if s.inShutdown.Load() != 0 {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func versionInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprint(w, version.Build.Version.String())
}

// Run starts the S3 compatible http server.
func (s *Peer) Run(ctx context.Context) (err error) {
	defer mon.Task()(&ctx)(&err)

	// Minio, Gateway, and the LogTarget are global, so additionally ensure only one
	// of each are added, such may be the case if starting multiple servers in parallel.
	minioOnce.Do(func() {
		minio.StartMinio(!s.config.InsecureDisableTLS)
	})

	var g errs2.Group

	// The processor has to outlive the HTTP server's drain, because requests
	// that are still in flight queue access log entries into it. So it
	// deliberately doesn't get ctx: cancelling ctx is how a graceful shutdown
	// starts, and it reaches us while Close is still draining the server.
	// Close stops the processor instead, once that drain has finished.
	//
	// It still gets a context that is canceled once closing the processor has
	// returned, though. If closing gave up on its shutdown timeout because an
	// upload is wedged, that's the last resort that makes Run return, so that
	// the group below doesn't wait for the wedged upload forever.
	processorCtx, cancelProcessor := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelProcessor()
	go func() {
		select {
		case <-s.processorClosed.Signaled():
			cancelProcessor()
		case <-processorCtx.Done():
		}
	}()
	g.Go(func() error { return s.processor.Run(processorCtx) })
	g.Go(func() error {
		// The processor only returns from Run once it's closed, so if the
		// HTTP server stops on its own (e.g. the startup check failed), close
		// the processor here. Otherwise waiting for the group below would
		// block forever, and the server's error would never be reported. Any
		// error here isn't dropped: closeProcessor memoizes it for Close.
		//
		// Only when Close isn't already driving this, though: Shutdown makes
		// Serve return as soon as the listeners are closed, while in-flight
		// requests are still being drained and still queueing access log
		// entries. Closing the processor at that point would drop them. Close
		// closes the processor unconditionally once the drain is done, so
		// waiting for the group below still terminates.
		defer func() {
			if s.inShutdown.Load() == 0 {
				_ = s.closeProcessor()
			}
		}()
		return s.server.Run(ctx)
	})

	return errs.Combine(g.Wait()...)
}

// closeProcessor closes the access logs processor, at most once. Closing it
// twice would queue already-shipped parcels onto a closed upload queue.
func (s *Peer) closeProcessor() error {
	s.closeProcessorOnce.Do(func() {
		s.closeProcessorErr = s.processor.Close()
		s.processorClosed.Signal()
	})
	return s.closeProcessorErr
}

// Close shuts down the server and all underlying resources.
func (s *Peer) Close() error {
	s.inShutdown.Store(1)
	if s.config.ShutdownDelay > 0 {
		s.log.Info("Waiting before server shutdown", zap.Duration("delay", s.config.ShutdownDelay))
		time.Sleep(s.config.ShutdownDelay)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// NOTE: httpserver.Shutdown and accesslogs.Processor has its own
	// configured timeout.
	return Error.Wrap(errs.Combine(s.closeLayer(ctx), s.server.Shutdown(), s.closeProcessor()))
}

// Address returns the web address the peer is listening on.
func (s *Peer) Address() string {
	return s.server.Addr()
}

// AddressTLS returns the TLS web address the peer is listening on.
func (s *Peer) AddressTLS() string {
	return s.server.AddrTLS()
}
