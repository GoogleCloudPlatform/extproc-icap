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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	icapclient "github.com/rosmo/icap-client"
)

type HttpRequest struct {
	http.Request
}

type HttpResponse struct {
	http.Response
}

type Request struct {
	RequestId string `json:"request_id"`

	Request     HttpRequest `json:"request"`
	RequestBody []byte      `json:"request_body,omitempty"`

	RequestHeaderUpdated bool
	RequestBodyUpdated   bool

	FilterMetadata      map[string]interface{}
	TypedFilterMetadata map[string]interface{}

	Response     HttpResponse `json:"response"`
	ResponseBody []byte       `json:"response_body,omitempty"`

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

	ProcessRequests  bool `json:"process_requests"`
	ProcessResponses bool `json:"process_responses"`
	FailClosed       bool `json:"fail_closed"`

	CacheReqMOD  bool `json:"cache_reqmod"`
	CacheRespMOD bool `json:"cache_respmod"`

	UseImmediateResponse bool `json:"use_immediate_response"`
	ModifiedStatusCode   *int `json:"modified_status_code"`
}

type IcapProcessor interface {
	StartServer(port int) error
	StopServer() error

	ProcessRequestViaICAP(ctx context.Context, request *Request, bearerAuth bool, useCache bool, cache *IcapReplyCache) (*Request, error)
	ProcessResponseViaICAP(ctx context.Context, request *Request, bearerAuth bool, useCache bool, cache *IcapReplyCache) (*Request, error)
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
}

var bearerToken *auth.Token
var authCredentials *auth.Credentials

type SendFromCacheFunc func(cacheKey string)

func (c IcapProcessorConfig) LogValue() slog.Value {
	icapUrlParsedStr := "*ERROR*"
	icapUrlParsed, err := url.Parse(c.IcapURL)
	if err == nil {
		icapUrlParsedStr = icapUrlParsed.Redacted()
	}
	return slog.GroupValue(
		slog.String("project_id", c.ProjectID),
		slog.String("icap_url", icapUrlParsedStr),
		slog.Duration("icap_timeout", c.IcapTimeout),
		slog.Bool("icap_bearer_auth", c.IcapBearerAuth),
		slog.Bool("process_requests", c.ProcessRequests),
		slog.Bool("process_responses", c.ProcessResponses),
		slog.Bool("fail_closed", c.FailClosed),
		slog.Bool("cache_reqmod", c.CacheReqMOD),
		slog.Bool("cache_respmod", c.CacheRespMOD),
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

func refreshAuthCredentials(ctx context.Context) error {
	var err error
	if authCredentials == nil {
		authCredentials, err = credentials.DetectDefault(&credentials.DetectOptions{
			Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"},
		})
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

	bearerToken, err = authCredentials.Token(ctx)
	if err != nil {
		return fmt.Errorf("failed to get token: %w", err)
	}
	return nil
}

func (p IcapProcessorImpl) ProcessRequestViaICAP(ctx context.Context, request *Request, bearerAuth bool, useCache bool, cache *IcapReplyCache) (*Request, error) {
	if !p.Config.ProcessRequests {
		return request, nil
	}
	p.Logger.Debug("Scanning request")

	if bearerAuth {
		err := refreshAuthCredentials(ctx)
		if err != nil {
			return nil, err
		}
	}

	httpReq := request.Request.Request
	httpReq.Body = io.NopCloser(bytes.NewReader(request.RequestBody))

	var resp icapclient.Response
	var responseWasCached bool = false
	reqCacheKey := ""
	if useCache {
		reqDumped, err := httputil.DumpRequest(&httpReq, true)
		if err != nil {
			return nil, err
		}
		respHash := sha256.New()
		respHash.Write(reqDumped)
		reqCacheKey = fmt.Sprintf("REQ:%x", respHash.Sum(nil))
		cachedResponse, err := (*cache).Get(reqCacheKey)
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
		req, err := icapclient.NewRequest(ctx, icapclient.MethodREQMOD, p.Config.IcapURL, &httpReq, nil)
		if err != nil {
			return nil, fmt.Errorf("Failed to create REQMOD request: %+v", err.Error())
		}
		if bearerAuth && bearerToken != nil {
			req.Header["authorization"] = []string{fmt.Sprintf("Bearer %s", bearerToken.Value)}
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
				receivedBody, err := p.readRawChunkedPayload(bufio.NewReader(resp.ContentRequest.Body), true)
				if err == nil {
					request.RequestBody = receivedBody
					request.RequestBodyUpdated = true

					icapReply.RequestHeaders = resp.ContentRequest.Header
					icapReply.RequestContentLength = resp.ContentRequest.ContentLength
					icapReply.RequestBody = receivedBody
				} else {
					return nil, err
				}
			} else {
				return nil, err
			}
			(*cache).Set(reqCacheKey, icapReply)
		} else {
			(*cache).Set(reqCacheKey, icapReply)
			return nil, err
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

func (p IcapProcessorImpl) ProcessResponseViaICAP(ctx context.Context, request *Request, bearerAuth bool, useCache bool, cache *IcapReplyCache) (*Request, error) {
	if !p.Config.ProcessResponses {
		return request, nil
	}

	if bearerAuth {
		err := refreshAuthCredentials(ctx)
		if err != nil {
			return nil, err
		}
	}

	httpResp := request.Response.Response
	httpResp.Body = io.NopCloser(bytes.NewReader(request.ResponseBody))

	var resp icapclient.Response
	var responseWasCached bool = false
	respCacheKey := ""
	if useCache {
		respDumped, err := httputil.DumpResponse(&httpResp, true)
		if err != nil {
			return nil, err
		}
		respHash := sha256.New()
		respHash.Write(respDumped)
		respCacheKey = fmt.Sprintf("RESP:%x", respHash.Sum(nil))
		cachedResponse, err := (*cache).Get(respCacheKey)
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

	var err error
	if !responseWasCached {
		req, err := icapclient.NewRequest(ctx, icapclient.MethodRESPMOD, p.Config.IcapURL, nil, &httpResp)
		if err != nil {
			return nil, fmt.Errorf("Failed to create RESPMOD request: %+v", err.Error())
		}
		if bearerAuth && bearerToken != nil {
			req.Header["authorization"] = []string{fmt.Sprintf("Bearer %s", bearerToken.Value)}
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

					icapReply.ResponseHeaders = resp.ContentResponse.Header
					icapReply.ResponseContentLength = resp.ContentResponse.ContentLength
					icapReply.ResponseBody = receivedBody
				} else {
					return nil, err
				}
			} else {
				return nil, err
			}
			(*cache).Set(respCacheKey, icapReply)
		} else {
			(*cache).Set(respCacheKey, icapReply)
			return nil, err
		}
	}

	return request, nil
}
