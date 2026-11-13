/*
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
*/

package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	icapprocessor "github.com/GoogleCloudPlatform/extproc-icap"
	"github.com/GoogleCloudPlatform/extproc-icap/internal/cache"
	icapprocessorgrpc "github.com/GoogleCloudPlatform/extproc-icap/internal/grpc"
)

func main() {
	// Catch SIGINT and SIGTERM to shut down cleanly
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	projectIDPtr := flag.String("project", os.Getenv("GOOGLE_PROJECT"), "Google Cloud project ID")
	defaultPort := 8080
	if os.Getenv("PORT") != "" {
		var err error
		defaultPort, err = strconv.Atoi(os.Getenv("PORT"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid PORT set!\n")
			os.Exit(3)
		}
	}
	portPtr := flag.Int("port", defaultPort, "Port to listen to")
	icapURLPtr := flag.String("icap-url", os.Getenv("ICAP_URL"), "ICAP URL (icap://<host>:<port>/<path>)")

	processRequestHeadersPtr := flag.Bool("process-request-headers", false, "Process request headers (REQMOD)")
	processRequestBodiesPtr := flag.Bool("process-request-bodies", false, "Process request bodies (REQMOD)")
	processResponseHeadersPtr := flag.Bool("process-response-headers", false, "Process response headers (RESPMOD)")
	processResponseBodiesPtr := flag.Bool("process-response-bodies", true, "Process response bodies (RESPMOD)")
	cacheReqmodPtr := flag.Bool("cache-request-replies", false, "Cache request processing replies (REQMOD)")
	cacheRespmodPtr := flag.Bool("cache-response-replies", true, "Cache response processing replies (RESPMOD)")
	requestCacheLifetimePtr := flag.Duration("request-cache-lifetime", 600*time.Second, "Request cache lifetime (ie. maximum duration of request lifetime + processing duration)")
	replyCacheLifetimePtr := flag.Duration("reply-cache-lifetime", 600*time.Second, "Cache lifetime of ICAP replies")
	replyCacheCapacityPtr := flag.Int("reply-cache-capacity", 1000, "Maximum capacity of the ICAP reply cache")
	icapAuthenticationPtr := flag.Bool("icap-authentication", false, "Add authentication to calls to ICAP server (service account bearer token)")
	// icapTunnelingPtr := flag.Bool("icap-tunneling", false, "Tunnel ICAP connections through HTTP/2 h2c")
	useImmediateResponsePtr := flag.Bool("immediate-response", true, "Use immediate response return")
	modificationStatusCodePtr := flag.Int("override-modified-status", 0, "Override status code on response (only when using immediate response)")
	ignoreRequestHeadersPtr := flag.String("ignore-request-headers", "", "List of headers ignored by request modification (separated by comma)")
	ignoreResponseHeadersPtr := flag.String("ignore-response-headers", "", "List of headers ignored by response modification (separated by comma)")
	failClosedPtr := flag.Bool("fail-closed", true, "Failed closed on any ICAP errors")
	icapTimeoutPtr := flag.Duration("icap-timeout", 1000*time.Millisecond, "ICAP server timeout in seconds")
	tlsSkipVerifyPtr := flag.Bool("tls-skip-verify", false, "Skip TLS certificate verification")
	tlsCertificatePtr := flag.String("tls-certificate", "", "Add additional TLS certificate(s) to verification")

	logLevelPtr := flag.String("log-level", "INFO", "Set log level (DEBUG, INFO, WARN, ERROR)")
	flag.Parse()

	logHandlerOptions := slog.HandlerOptions{}
	switch strings.ToUpper(*logLevelPtr) {
	case "DEBUG":
		logHandlerOptions.Level = slog.LevelDebug
	case "INFO":
		logHandlerOptions.Level = slog.LevelInfo
	case "WARN":
		logHandlerOptions.Level = slog.LevelWarn
	case "ERROR":
		logHandlerOptions.Level = slog.LevelError
	}
	logHandler := slog.NewJSONHandler(os.Stderr, &logHandlerOptions)
	logger := slog.New(logHandler)

	if *modificationStatusCodePtr == 0 {
		modificationStatusCodePtr = nil
	}

	ignoredReqHeaders := make([]string, 0)
	for _, v := range strings.Split(*ignoreRequestHeadersPtr, ",") {
		ignoredReqHeaders = append(ignoredReqHeaders, strings.ToLower(strings.TrimSpace(v)))
	}

	ignoredRespHeaders := make([]string, 0)
	for _, v := range strings.Split(*ignoreResponseHeadersPtr, ",") {
		ignoredRespHeaders = append(ignoredRespHeaders, strings.ToLower(strings.TrimSpace(v)))
	}

	systemCertPool, err := x509.SystemCertPool()
	if err != nil {
		panic(err)
	}
	if *tlsCertificatePtr != "" {
		logger.Info("Loading CA certificate", "cert_file", *tlsCertificatePtr)
		caPEMBytes, err := os.ReadFile(*tlsCertificatePtr)
		if err != nil {
			logger.Error("Failed to load certificate!", "cert_file", *tlsCertificatePtr)
			os.Exit(5)
		}
		if ok := systemCertPool.AppendCertsFromPEM(caPEMBytes); !ok {
			logger.Error("Failed to add loaded certificate to pool!", "cert_file", *tlsCertificatePtr)
			os.Exit(5)
		}
	}

	config := icapprocessor.IcapProcessorConfig{
		ProjectID:              *projectIDPtr,
		IcapURL:                *icapURLPtr,
		IcapTimeout:            *icapTimeoutPtr,
		IcapBearerAuth:         *icapAuthenticationPtr,
		IcapTunneling:          false,
		TlsSkipVerify:          *tlsSkipVerifyPtr,
		TlsCertPool:            systemCertPool,
		ProcessRequestHeaders:  *processRequestHeadersPtr,
		ProcessRequestBodies:   *processRequestBodiesPtr,
		ProcessResponseHeaders: *processResponseHeadersPtr,
		ProcessResponseBodies:  *processResponseBodiesPtr,
		FailClosed:             *failClosedPtr,
		CacheReqMOD:            *cacheReqmodPtr,
		CacheRespMOD:           *cacheRespmodPtr,
		UseImmediateResponse:   *useImmediateResponsePtr,
		ModifiedStatusCode:     modificationStatusCodePtr,
		IgnoreRequestHeaders:   ignoredReqHeaders,
		IgnoreResponseHeaders:  ignoredRespHeaders,
	}

	logger.Info("Configuration", "config", config)

	if config.ProjectID == "" {
		fmt.Fprintf(os.Stderr, "Please set GOOGLE_PROJECT environment variable or project flag!\n")
		os.Exit(1)
	}
	if config.IcapURL == "" {
		fmt.Fprintf(os.Stderr, "Please set ICAP_URL environment variable or icap-url flag!\n")
		os.Exit(1)
	}
	if !strings.HasPrefix(config.IcapURL, "icap://") && !strings.HasPrefix(config.IcapURL, "icaps://") {
		fmt.Fprintf(os.Stderr, "ICAP url must start with icap:// (or icaps://) prefix!\n")
		os.Exit(1)
	}

	requestCache, err := cache.NewRequestCache(*requestCacheLifetimePtr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to initialize request cache\n")
		os.Exit(4)
	}

	replyCache, err := cache.NewIcapReplyCache(*replyCacheLifetimePtr, uint64(*replyCacheCapacityPtr))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to initialize ICAP reply cache\n")
		os.Exit(4)
	}

	rl, err := icapprocessorgrpc.NewGrpcIcapProcessor(config, requestCache, replyCache, logger)
	if err != nil {
		panic(err)
	}
	rl.StartServer(*portPtr)
	<-sigs
	rl.StopServer()
}
