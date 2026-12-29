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

package icapprocessor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	icapclient "github.com/rosmo/icap-client"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/idtoken"
)

type HttpRequest struct {
	http.Request
}

type HttpResponse struct {
	http.Response
}

type Request struct {
	RequestId string `json:"request_id"`

	Request        HttpRequest `json:"request"`
	RequestBody    []byte      `json:"request_body,omitempty"`
	RequestHeaders http.Header `json:"request_headers,omitempty"`

	RequestHeaderUpdated bool
	RequestBodyUpdated   bool

	FilterMetadata      map[string]interface{}
	TypedFilterMetadata map[string]interface{}

	Response        HttpResponse `json:"response"`
	ResponseBody    []byte       `json:"response_body,omitempty"`
	ResponseHeaders http.Header  `json:"response_headers,omitempty"`

	ResponseHeaderUpdated bool
	ResponseBodyUpdated   bool
}

type IcapRequestCache interface {
	Set(key string, value Request) error
	Get(key string) (*Request, error)
	Delete(key string) error
	Keys() ([]string, error)
	Finalize() error
}

type IcapReply struct {
	StatusCode            int
	Status                string
	PreviewBytes          int
	RequestHeaders        http.Header
	RequestContentLength  int64
	RequestBody           []byte
	ResponseHeaders       http.Header
	ResponseBody          []byte
	ResponseContentLength int64
}

type IcapReplyCache interface {
	Set(key string, value IcapReply) error
	Get(key string) (*IcapReply, error)
	Delete(key string) error
	Keys() ([]string, error)
	Finalize() error
}

type IcapProcessorConfig struct {
	ProjectID      string        `json:"project_id"`
	IcapURL        string        `json:"icap_url"`
	IcapTimeout    time.Duration `json:"icap_timeout"`
	IcapBearerAuth bool          `json:"icap_bearer_auth"`
	IcapTunneling  bool          `json:"icap_h2c_tunneling"`

	TlsSkipVerify          bool           `json:"tls_skip_verify"`
	TlsCertPool            *x509.CertPool `json:"-"`
	ProcessRequestHeaders  bool           `json:"process_request_headers"`
	ProcessResponseHeaders bool           `json:"process_response_headers"`
	ProcessRequestBodies   bool           `json:"process_request_bodies"`
	ProcessResponseBodies  bool           `json:"process_response_bodies"`

	FailClosed bool `json:"fail_closed"`

	CacheReqMOD  bool `json:"cache_reqmod"`
	CacheRespMOD bool `json:"cache_respmod"`

	UseImmediateResponse bool `json:"use_immediate_response"`
	ModifiedStatusCode   *int `json:"modified_status_code"`

	IgnoreRequestHeaders  []string `json:"ignore_request_headers"`
	IgnoreResponseHeaders []string `json:"ignore_response_headers"`
}

type IcapProcessor interface {
	StartServer(port int) error
	StopServer() error

	ProcessRequestViaICAP(ctx context.Context, request *Request) (*Request, error)
	ProcessResponseViaICAP(ctx context.Context, request *Request) (*Request, error)
}

type IcapProcessorImpl struct {
	IcapProcessor

	StopRequested chan bool
	Stopped       chan bool

	Logger     *slog.Logger
	Cache      *IcapRequestCache
	ReplyCache *IcapReplyCache
	Client     *icapclient.Client

	Config IcapProcessorConfig

	ClientMutex sync.Mutex
}

var bearerToken *oauth2.Token
var authCredentials *oauth2.TokenSource

type SendFromCacheFunc func(cacheKey string)

func (c IcapProcessorConfig) LogValue() slog.Value {
	icapUrlParsedStr := "*ERROR*"
	icapUrlParsed, err := url.Parse(c.IcapURL)
	if err == nil {
		icapUrlParsedStr = icapUrlParsed.Redacted()
	}
	attrs := []slog.Attr{
		slog.String("project_id", c.ProjectID),
		slog.String("icap_url", icapUrlParsedStr),
		slog.Duration("icap_timeout", c.IcapTimeout),
		slog.Bool("icap_bearer_auth", c.IcapBearerAuth),
		slog.Bool("icap_h2c_tunneling", c.IcapTunneling),
		slog.Bool("tls_skip_verify", c.TlsSkipVerify),
		slog.Any("process_requests", slog.GroupValue(
			slog.Bool("headers", c.ProcessRequestHeaders),
			slog.Bool("bodies", c.ProcessRequestBodies),
		)),
		slog.Any("process_responses", slog.GroupValue(
			slog.Bool("headers", c.ProcessResponseHeaders),
			slog.Bool("bodies", c.ProcessResponseBodies),
		)),
		slog.Bool("fail_closed", c.FailClosed),
		slog.Bool("cache_reqmod", c.CacheReqMOD),
		slog.Bool("cache_respmod", c.CacheRespMOD),
		slog.Bool("immediate_response", c.UseImmediateResponse),
		slog.String("ignore_request_headers", strings.Join(c.IgnoreRequestHeaders, ",")),
		slog.String("ignore_response_headers", strings.Join(c.IgnoreResponseHeaders, ",")),
	}
	if c.ModifiedStatusCode != nil {
		attrs = append(attrs, slog.Int("modified_status_code", *c.ModifiedStatusCode))
	}
	return slog.GroupValue(
		attrs...,
	)
}

func (r HttpRequest) LogValue() slog.Value {
	headerVals := make([]slog.Attr, 0)
	for k, v := range r.Header {
		vals := strings.Join(v, "\n")
		headerVals = append(headerVals, slog.String(k, vals))
	}
	return slog.GroupValue(
		slog.String("method", r.Method),
		slog.String("url", fmt.Sprintf("%s://%s%s", r.URL.Scheme, r.URL.Host, r.URL.Path)),
		slog.Any("headers", slog.GroupValue(headerVals...)),
	)
}

func (r HttpResponse) LogValue() slog.Value {
	headerVals := make([]slog.Attr, 0)
	for k, v := range r.Header {
		vals := strings.Join(v, "\n")
		headerVals = append(headerVals, slog.String(k, vals))
	}
	trailerHeaderVals := make([]slog.Attr, 0)
	for k, v := range r.Trailer {
		vals := strings.Join(v, "\n")
		trailerHeaderVals = append(trailerHeaderVals, slog.String(k, vals))
	}
	return slog.GroupValue(
		slog.Int("status_code", r.StatusCode),
		slog.String("status", r.Status),
		slog.String("transfer_encoding", strings.Join(r.TransferEncoding, ",")),
		slog.Int64("content_length", r.ContentLength),
		slog.Any("headers", slog.GroupValue(headerVals...)),
		slog.Any("trailer", slog.GroupValue(trailerHeaderVals...)),
	)
}

func (r Request) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("request_id", r.RequestId),
		slog.Any("request", r.Request),
		slog.Int("request_body_length", len(r.RequestBody)),
		slog.Any("response", r.Response),
		slog.Int("response_body_length", len(r.ResponseBody)),
	)
}

func NewRequest(requestId string) *Request {
	httpReq, err := http.NewRequest("GET", "http://example.com", nil)
	if err != nil {
		return nil
	}
	req := HttpRequest{Request: *httpReq}
	return &Request{
		RequestId: requestId,
		Request:   req,
		Response: HttpResponse{
			Header:  make(http.Header, 0),
			Trailer: make(http.Header, 0),
		},
	}
}

// https://github.com/googleapis/google-api-go-client/issues/873#issuecomment-779788114
func IDTokenTokenSource(ctx context.Context, audience string) (*oauth2.TokenSource, error) {
	// First we try the idtoken package, which only works for service accounts
	ts, err := idtoken.NewTokenSource(ctx, audience)
	if err != nil {
		if !strings.Contains(err.Error(), `"authorized_user"`) {
			return nil, err
		}
		// If that fails, we use our Application Default Credentials to fetch an id_token on the fly
		gts, err := google.DefaultTokenSource(ctx)
		if err != nil {
			return nil, err
		}
		ts = oauth2.ReuseTokenSource(nil, &idTokenSource{TokenSource: gts})
	}
	return &ts, nil
}

// idTokenSource is an oauth2.TokenSource that wraps another
// It takes the id_token from TokenSource and passes that on as a bearer token
type idTokenSource struct {
	TokenSource oauth2.TokenSource
}

func (s *idTokenSource) Token() (*oauth2.Token, error) {
	token, err := s.TokenSource.Token()
	if err != nil {
		return nil, err
	}

	idToken, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, fmt.Errorf("token did not contain an id_token")
	}

	return &oauth2.Token{
		AccessToken: idToken,
		TokenType:   "Bearer",
		Expiry:      token.Expiry,
	}, nil
}

func (p *IcapProcessorImpl) refreshAuthCredentials(ctx context.Context, icapURL string) error {
	var err error
	if authCredentials == nil {
		icapURLParsed, err := url.Parse(icapURL)
		if err != nil {
			return fmt.Errorf("failed to parse ICAP url: %w", err)
		}
		audience := fmt.Sprintf("https://%s/", icapURLParsed.Hostname())

		authCredentials, err = IDTokenTokenSource(ctx, audience)
		if err != nil {
			return fmt.Errorf("failed to detect credentials: %w", err)
		}
	}

	if bearerToken != nil {
		// Don't refresh token if there is still time left
		if bearerToken.Expiry.Compare(time.Now().Add(-30*time.Second)) > 0 {
			return nil
		}
	}

	bearerToken, err = (*authCredentials).Token()
	if err != nil {
		return fmt.Errorf("failed to get token: %w", err)
	}

	if p.Config.IcapTunneling {
		// Only have one refresh happening at a time
		p.ClientMutex.Lock()
		p.SetupIcapClient(ctx, p.Config)
		p.ClientMutex.Unlock()
	}

	return nil
}

func (p IcapProcessorImpl) getIcapURL(config IcapProcessorConfig) string {
	if strings.HasPrefix(config.IcapURL, "icap://") {
		return config.IcapURL
	}
	return strings.Replace(config.IcapURL, "icaps://", "icap://", 1)
}

func (p IcapProcessorImpl) ProcessRequestViaICAP(ctx context.Context, request *Request) (*Request, error) {
	p.Logger.Debug("Scanning request")

	httpReq := request.Request.Request
	httpReq.Body = io.NopCloser(bytes.NewReader(request.RequestBody))

	var resp icapclient.Response
	var responseWasCached bool = false
	reqCacheKey := ""
	if p.Config.CacheReqMOD {
		reqDumped, err := httputil.DumpRequest(&httpReq, true)
		if err != nil {
			return nil, err
		}
		respHash := sha256.New()
		respHash.Write(reqDumped)
		reqCacheKey = fmt.Sprintf("REQ:%x", respHash.Sum(nil))
		cachedResponse, err := (*p.ReplyCache).Get(reqCacheKey)
		if cachedResponse != nil {
			resp.StatusCode = (*cachedResponse).StatusCode
			resp.Status = (*cachedResponse).Status
			resp.PreviewBytes = (*cachedResponse).PreviewBytes
			resp.ContentRequest = &http.Request{
				Header:        (*cachedResponse).RequestHeaders,
				ContentLength: (*cachedResponse).RequestContentLength,
				Body:          io.NopCloser(bytes.NewReader((*cachedResponse).RequestBody)),
			}
			responseWasCached = true
		}
	}

	var err error
	if !responseWasCached {
		req, err := icapclient.NewRequest(ctx, icapclient.MethodREQMOD, p.getIcapURL(p.Config), &httpReq, nil)
		if err != nil {
			return nil, fmt.Errorf("Failed to create REQMOD request: %+v", err.Error())
		}
		if p.Config.IcapBearerAuth && !p.Config.IcapTunneling && bearerToken != nil {
			req.Header["proxy-authorization"] = []string{fmt.Sprintf("Bearer %s", bearerToken.AccessToken)}
		}
		resp, err = p.Client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("Failed to perform REQMOD request: %+v", err.Error())
		}
	}
	icapReply := IcapReply{
		StatusCode:   resp.StatusCode,
		Status:       resp.Status,
		PreviewBytes: resp.PreviewBytes,
	}
	p.Logger.Info("ICAP server response to REQMOD", "request", request.Request, "status_code", resp.StatusCode, "status", resp.Status)
	if resp.StatusCode != http.StatusNoContent {
		// Content modified
		if resp.StatusCode == http.StatusOK {
			if resp.ContentRequest != nil {
				icapReply.RequestHeaders = resp.ContentRequest.Header

				var responseHeaders http.Header = make(http.Header)
				for k, v := range resp.ContentRequest.Header {
					var addHeader bool = true
					for _, ignoredHeader := range p.Config.IgnoreRequestHeaders {
						if strings.ToLower(k) == ignoredHeader {
							addHeader = false
							break
						}
					}
					if addHeader {
						responseHeaders[k] = v
					}
				}
				if !maps.EqualFunc(request.Request.Header, responseHeaders, func(v1 []string, v2 []string) bool {
					if cmp.Diff(v1, v2, cmpopts.SortSlices(func(a, b string) bool { return a < b })) == "" {
						return true
					}
					return false
				}) {
					request.RequestHeaders = resp.ContentRequest.Header
					request.RequestHeaderUpdated = true
				}

				var receivedBody []byte
				if responseWasCached {
					receivedBody, err = io.ReadAll(resp.ContentRequest.Body)
				} else {
					receivedBody, err = p.readRawChunkedPayload(bufio.NewReader(resp.ContentRequest.Body), true)
				}
				if err == nil {
					request.RequestBody = receivedBody
					request.RequestBodyUpdated = true

					icapReply.RequestContentLength = resp.ContentRequest.ContentLength
					icapReply.RequestBody = receivedBody
				} else {
					return nil, err
				}
			} else {
				return nil, fmt.Errorf("ICAP REQMOD 200 response missing encapsulated request")
			}
			(*p.ReplyCache).Set(reqCacheKey, icapReply)
		} else {
			return nil, fmt.Errorf("unexpected ICAP REQMOD status %d %s", resp.StatusCode, resp.Status)
		}
	}

	return request, nil
}

// Some brokenness from c-icap, function to read the body at least somewhat nicely
func (p IcapProcessorImpl) readRawChunkedPayload(r *bufio.Reader, ignoreBroken bool) ([]byte, error) {
	var fullPayload []byte

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			if ignoreBroken {
				fullPayload = append(fullPayload, line...)
				return fullPayload, nil
			}
			return nil, err
		}

		line = strings.TrimSpace(line)
		chunkSize, err := strconv.ParseInt(line, 16, 64)
		if err != nil {
			if ignoreBroken {
				fullPayload = append(fullPayload, line...)
				return fullPayload, nil
			}
			return nil, fmt.Errorf("invalid chunk header: %w", err)
		}

		if chunkSize == 0 {
			break
		}
		const maxChunkSize = 64 << 20 // 64 MiB
		if chunkSize < 0 || chunkSize > maxChunkSize {
			return nil, fmt.Errorf("invalid chunk size: %d", chunkSize)
		}

		buf := make([]byte, chunkSize)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		fullPayload = append(fullPayload, buf...)

		if _, err := r.ReadString('\n'); err != nil {
			return nil, err
		}
	}

	return fullPayload, nil
}

func (p IcapProcessorImpl) ProcessResponseViaICAP(ctx context.Context, request *Request) (*Request, error) {
	if p.Config.IcapBearerAuth {
		err := p.refreshAuthCredentials(ctx, p.Config.IcapURL)
		if err != nil {
			return nil, err
		}
	}

	httpResp := request.Response.Response
	httpResp.Body = io.NopCloser(bytes.NewReader(request.ResponseBody))

	var resp icapclient.Response
	var responseWasCached bool = false
	respCacheKey := ""
	if p.Config.CacheRespMOD {
		respDumped, err := httputil.DumpResponse(&httpResp, true)
		if err != nil {
			return nil, err
		}
		respHash := sha256.New()
		respHash.Write(respDumped)
		respCacheKey = fmt.Sprintf("RESP:%x", respHash.Sum(nil))
		cachedResponse, err := (*p.ReplyCache).Get(respCacheKey)
		if cachedResponse != nil {
			resp.StatusCode = (*cachedResponse).StatusCode
			resp.Status = (*cachedResponse).Status
			resp.PreviewBytes = (*cachedResponse).PreviewBytes
			resp.ContentResponse = &http.Response{
				Header:        (*cachedResponse).ResponseHeaders,
				ContentLength: (*cachedResponse).ResponseContentLength,
				Body:          io.NopCloser(bytes.NewReader((*cachedResponse).ResponseBody)),
			}
			responseWasCached = true
		}
	}

	if !responseWasCached {
		req, err := icapclient.NewRequest(ctx, icapclient.MethodRESPMOD, p.getIcapURL(p.Config), nil, &httpResp)
		if err != nil {
			return nil, fmt.Errorf("Failed to create RESPMOD request: %+v", err.Error())
		}
		if p.Config.IcapBearerAuth && !p.Config.IcapTunneling && bearerToken != nil {
			req.Header["proxy-authorization"] = []string{fmt.Sprintf("Bearer %s", bearerToken.AccessToken)}
		}
		resp, err = p.Client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("Failed to perform RESPMOD request: %+v", err.Error())
		}
	}

	icapReply := IcapReply{
		StatusCode:   resp.StatusCode,
		Status:       resp.Status,
		PreviewBytes: resp.PreviewBytes,
	}
	p.Logger.Info("ICAP server response to RESPMOD", "status_code", resp.StatusCode, "status", resp.Status)

	if resp.StatusCode != http.StatusNoContent {
		// Content modified
		if resp.StatusCode == http.StatusOK {
			if resp.ContentResponse != nil {
				icapReply.ResponseHeaders = resp.ContentResponse.Header
				request.ResponseHeaders = resp.ContentResponse.Header

				var responseHeaders http.Header = make(http.Header)
				for k, v := range resp.ContentResponse.Header {
					var addHeader bool = true
					for _, ignoredHeader := range p.Config.IgnoreResponseHeaders {
						if strings.ToLower(k) == ignoredHeader {
							addHeader = false
							break
						}
					}
					if addHeader {
						responseHeaders[k] = v
					}
				}

				if !maps.EqualFunc(request.Response.Header, responseHeaders, func(v1 []string, v2 []string) bool {
					if cmp.Diff(v1, v2, cmpopts.SortSlices(func(a, b string) bool { return a < b })) == "" {
						return true
					}
					return false
				}) {
					request.ResponseHeaderUpdated = true
				}

				var receivedBody []byte
				var err error
				if responseWasCached {
					receivedBody, err = io.ReadAll(resp.ContentResponse.Body)
				} else {
					receivedBody, err = p.readRawChunkedPayload(bufio.NewReader(resp.ContentResponse.Body), true)
				}
				if err == nil {
					request.ResponseBody = receivedBody
					request.ResponseBodyUpdated = true

					icapReply.ResponseContentLength = resp.ContentResponse.ContentLength
					icapReply.ResponseBody = receivedBody
				} else {
					return nil, err
				}
			} else {
				return nil, fmt.Errorf("ICAP RESPMOD 200 response missing encapsulated response")
			}
			(*p.ReplyCache).Set(respCacheKey, icapReply)
		} else {
			return nil, fmt.Errorf("unexpected ICAP RESPMOD status %d %s", resp.StatusCode, resp.Status)
		}
	}

	return request, nil
}

func (p *IcapProcessorImpl) SetupIcapClient(ctx context.Context, config IcapProcessorConfig) error {
	var err error
	clientOpts := []icapclient.ConfigOption{
		icapclient.WithICAPConnectionTimeout(config.IcapTimeout),
	}
	if config.IcapBearerAuth {
		err = p.refreshAuthCredentials(ctx, p.Config.IcapURL)
		if err != nil {
			return err
		}
	}

	if strings.HasPrefix(config.IcapURL, "icaps://") {
		tlsCfg := &tls.Config{
			InsecureSkipVerify: config.TlsSkipVerify,
			RootCAs:            config.TlsCertPool,
			MinVersion:         tls.VersionTLS12,
		}
		clientOpts = append(clientOpts, icapclient.WithTLSConfig(tlsCfg))

		if config.IcapTunneling {
			clientOpts = append(clientOpts, icapclient.WithH2Tunnel())
			if config.IcapBearerAuth {
				// Add authentication header for proxy
				clientOpts = append(clientOpts, icapclient.WithH2ConnectHeader(http.Header{
					"authorization": []string{fmt.Sprintf("Bearer %s", bearerToken.AccessToken)},
				}))
			}
		}
	} else {
		if config.IcapTunneling {
			clientOpts = append(clientOpts, icapclient.WithH2CTunnel())
			if config.IcapBearerAuth {
				// Add authentication header for proxy
				clientOpts = append(clientOpts, icapclient.WithH2CConnectHeader(http.Header{
					"authorization": []string{fmt.Sprintf("Bearer %s", bearerToken.AccessToken)},
				}))
			}
		}
	}

	client, err := icapclient.NewClient(clientOpts...)
	if err != nil {
		return err
	}
	p.Client = &client
	return nil
}

func NewIcapProcessor(logger *slog.Logger, config IcapProcessorConfig, cache *IcapRequestCache, replyCache *IcapReplyCache) (*IcapProcessorImpl, error) {
	icapImpl := IcapProcessorImpl{
		StopRequested: make(chan bool, 1),
		Stopped:       make(chan bool, 1),
		Logger:        logger,
		Cache:         cache,
		ReplyCache:    replyCache,
		Config:        config,
	}
	err := icapImpl.SetupIcapClient(context.TODO(), config)
	if err != nil {
		return nil, err
	}
	return &icapImpl, nil
}
