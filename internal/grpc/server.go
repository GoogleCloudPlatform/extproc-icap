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

package grpc

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/reflection"

	icapprocessor "github.com/GoogleCloudPlatform/extproc-icap"
	extprocutils "github.com/GoogleCloudPlatform/extproc-icap/pkg/utils"
	extprocbase "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	extproctype "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

type GrpcIcapProcessor struct {
	icapprocessor.IcapProcessorImpl

	GrpcServer *grpc.Server
}

type IcapProcessorCalloutService struct {
	extprocutils.GRPCCalloutService

	Processor *icapprocessor.IcapProcessorImpl
	Logger    *slog.Logger
	Cache     *icapprocessor.IcapRequestCache
}

var IcapProcessingFailedMessage string = "<h1>ICAP processing failed</h1>"
var IcapProcessingFailedStatusCode extproctype.StatusCode = extproctype.StatusCode_BadGateway

func NewIcapProcessorCalloutService(processor icapprocessor.IcapProcessorImpl, cache *icapprocessor.IcapRequestCache, logger *slog.Logger) *IcapProcessorCalloutService {
	service := &IcapProcessorCalloutService{
		Processor: &processor,
		Logger:    logger,
		Cache:     cache,
	}
	return service
}

func extractHTTP2StreamID(myStream any) (uint32, bool) {
	// Guard against unexpected panics if grpc-go internals change.
	defer func() {
		recover()
	}()

	v := reflect.ValueOf(myStream)

	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return 0, false
	}

	if ssField := v.FieldByName("ServerStream"); ssField.IsValid() {
		if ssField.Kind() == reflect.Interface {
			ssField = ssField.Elem()
		}
		if ssField.Kind() == reflect.Ptr {
			v = ssField.Elem()
		}
	}

	if v.Kind() != reflect.Struct {
		return 0, false
	}
	sField := v.FieldByName("s")
	if !sField.IsValid() || sField.Kind() != reflect.Ptr || sField.IsNil() {
		return 0, false
	}
	tStream := sField.Elem()
	if tStream.Kind() != reflect.Struct {
		return 0, false
	}

	idField := tStream.FieldByName("id")
	if !idField.IsValid() || idField.Kind() != reflect.Uint32 {
		return 0, false
	}

	return uint32(idField.Uint()), true
}

func (s *IcapProcessorCalloutService) handleFailedProcessing() (*extproc.ProcessingResponse, error) {
	return &extproc.ProcessingResponse{
		Response: &extproc.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extproc.ImmediateResponse{
				Status: &extproctype.HttpStatus{
					Code: IcapProcessingFailedStatusCode,
				},
				Body: []byte(IcapProcessingFailedMessage),
			},
		},
	}, nil
}

func (s *IcapProcessorCalloutService) calculateHeaderMutation(old *http.Header, new *http.Header) *extproc.HeadersResponse {
	headerMutation := &extproc.HeaderMutation{}

	for k, _ := range *old {
		if _, ok := (*new)[k]; !ok {
			s.Logger.Debug("Removing header", "header", k)
			headerMutation.RemoveHeaders = append(headerMutation.RemoveHeaders, k)
		}
	}
	for k, v := range *new {
		for _, vv := range v {
			s.Logger.Debug("Updating header", "header", k)
			headerMutation.SetHeaders = append(headerMutation.SetHeaders, &extprocbase.HeaderValueOption{
				Header: &extprocbase.HeaderValue{
					Key:      k,
					RawValue: []byte(vv),
				},
			})
		}
	}
	return &extproc.HeadersResponse{
		Response: &extproc.CommonResponse{
			HeaderMutation:  headerMutation,
			ClearRouteCache: false,
		},
	}
}

// Process processes incoming gRPC streams.
func (s *IcapProcessorCalloutService) Process(stream extproc.ExternalProcessor_ProcessServer) error {
	for {
		req, err := stream.Recv()
		if err != nil {
			return err
		}

		peer, ok := peer.FromContext(stream.Context())
		if !ok {
			s.Logger.Error("Failed to get peer information from context")
			return fmt.Errorf("Failed to get peer information from context")
		}

		// Does some magic to find the stream ID from underlying gRPC stream
		streamId, found := extractHTTP2StreamID(stream)
		var cacheKey string
		if found {
			cacheKey = fmt.Sprintf("%s:%s:%d", peer.Addr.String(), peer.LocalAddr.String(), streamId)
		} else {
			cacheKey = fmt.Sprintf("%s:%s", peer.Addr.String(), peer.LocalAddr.String())
		}

		currentRequest, _ := (*s.Cache).Get(cacheKey)

		s.Logger.Info("Processing incoming call", "requestId", cacheKey)

		var response *extproc.ProcessingResponse
		switch {
		case req.GetRequestHeaders() != nil:
			headers := req.GetRequestHeaders()
			s.Logger.Debug("Incoming HTTP request headers", "end_of_stream", headers.EndOfStream)
			if currentRequest == nil {
				currentRequest = icapprocessor.NewRequest(cacheKey)
			} else {
				s.Logger.Error("Received HTTP headers, but request already existed", "cacheKey", cacheKey)
			}

			for _, header := range headers.Headers.GetHeaders() {
				switch header.Key {
				case ":authority":
					currentRequest.Request.URL.Host = string(header.RawValue)
					currentRequest.Request.Host = string(header.RawValue)
				case ":method":
					currentRequest.Request.Method = string(header.RawValue)
				case ":path":
					currentRequest.Request.URL.Path = string(header.RawValue)
				case ":scheme":
					currentRequest.Request.URL.Scheme = string(header.RawValue)
				default:
					headerKey := http.CanonicalHeaderKey(header.Key)
					if _, ok := currentRequest.Request.Header[headerKey]; ok {
						currentRequest.Request.Header[headerKey] = append(currentRequest.Request.Header[headerKey], string(header.RawValue))
					} else {
						currentRequest.Request.Header[headerKey] = make([]string, 0)
						currentRequest.Request.Header[headerKey] = append(currentRequest.Request.Header[headerKey], string(header.RawValue))
					}
				}
			}
			// We don't really know this information
			currentRequest.Request.Proto = "HTTP/1.1"
			currentRequest.Request.ProtoMajor = 1
			currentRequest.Request.ProtoMinor = 1

			s.Logger.Debug("HTTP request (request headers)", "request", currentRequest)

			response = &extproc.ProcessingResponse{
				Response: &extproc.ProcessingResponse_RequestHeaders{
					RequestHeaders: &extproc.HeadersResponse{},
				},
			}

			if headers.EndOfStream {
				var updatedRequest *icapprocessor.Request
				var err error
				if (*s.Processor).Config.ProcessRequestHeaders {
					updatedRequest, err = (*s.Processor).ProcessRequestViaICAP(stream.Context(), currentRequest)
				}
				if err != nil {
					if (*s.Processor).Config.FailClosed {
						s.Logger.Error("Failed to process request via ICAP, failing closed.", "error", err)
						response, err = s.handleFailedProcessing()
					} else {
						s.Logger.Warn("Failed to process request via ICAP, continuing normally...", "error", err)
					}
				} else {
					if updatedRequest != nil {
						s.Logger.Debug("Processed via ICAP", "request_header_updated", updatedRequest.RequestHeaderUpdated)
						if updatedRequest.RequestHeaderUpdated {
							response = &extproc.ProcessingResponse{
								Response: &extproc.ProcessingResponse_RequestHeaders{
									RequestHeaders: s.calculateHeaderMutation(&currentRequest.Request.Header, &updatedRequest.RequestHeaders),
								},
							}
						}
						currentRequest = updatedRequest
					}
				}
			}

			if currentRequest != nil {
				(*s.Cache).Set(cacheKey, *currentRequest)
			}
		case req.GetResponseHeaders() != nil:
			headers := req.GetResponseHeaders()
			s.Logger.Debug("Incoming HTTP response headers", "end_of_stream", headers.EndOfStream)
			if currentRequest != nil {
				for _, header := range headers.Headers.GetHeaders() {
					s.Logger.Debug("Response header", "header", header.Key, "value", header.RawValue)
					switch header.Key {
					case ":status":
						statusSplit := strings.SplitN(string(header.RawValue), " ", 2)
						if len(statusSplit) > 0 {
							statusCode, err := strconv.Atoi(statusSplit[0])
							if err == nil {
								currentRequest.Response.StatusCode = statusCode
								currentRequest.Response.Status = http.StatusText(statusCode)
							}
						} else {
							currentRequest.Response.Status = string(header.RawValue)
						}
					default:
						headerKey := http.CanonicalHeaderKey(header.Key)
						if _, ok := currentRequest.Response.Header[headerKey]; ok {
							currentRequest.Response.Header[headerKey] = append(currentRequest.Response.Header[headerKey], string(header.RawValue))
						} else {
							currentRequest.Response.Header[headerKey] = make([]string, 0)
							currentRequest.Response.Header[headerKey] = append(currentRequest.Response.Header[headerKey], string(header.RawValue))
						}
						if header.Key == "content-length" {
							contentLength, err := strconv.ParseInt(string(header.RawValue), 10, 64)
							if err == nil {
								currentRequest.Response.ContentLength = contentLength
							}
						}
					}
				}
				// We don't really know this information and surprisingly the icap-client library
				// depends on HTTP/1.1 version
				currentRequest.Response.Proto = "HTTP/1.1"
				currentRequest.Response.ProtoMajor = 1
				currentRequest.Response.ProtoMinor = 1

				metadataContext := req.GetMetadataContext()
				for k, v := range metadataContext.FilterMetadata {
					for kk, vv := range v.AsMap() {
						s.Logger.Debug("Metadata", "topkey", k, "key", kk, "value", vv)
					}
				}
				for k, v := range metadataContext.TypedFilterMetadata {
					s.Logger.Debug("Metadata", "topkey", k, "value", v)
				}
				response = &extproc.ProcessingResponse{
					Response: &extproc.ProcessingResponse_ResponseHeaders{
						ResponseHeaders: &extproc.HeadersResponse{},
					},
				}
				if headers.EndOfStream || (*s.Processor).Config.ProcessResponseHeaders {
					var updatedRequest *icapprocessor.Request
					var err error
					if (*s.Processor).Config.ProcessResponseHeaders {
						// Remove Content-Length & Transfer-Encoding from this, since we don't have body
						newResponseHeaders := http.Header{}
						for k, v := range currentRequest.Response.Header {
							if strings.ToLower(k) != "content-length" && strings.ToLower(k) != "transfer-encoding" {
								newResponseHeaders[k] = v
							}
						}
						savedHeaders := currentRequest.Response.Header
						savedContentLength := currentRequest.Response.ContentLength
						currentRequest.Response.ContentLength = 0
						currentRequest.Response.Header = newResponseHeaders
						updatedRequest, err = (*s.Processor).ProcessResponseViaICAP(stream.Context(), currentRequest)
						if updatedRequest != nil {
							updatedRequest.Response.Header = savedHeaders
							updatedRequest.Response.ContentLength = savedContentLength
						}
					}
					if err != nil {
						if (*s.Processor).Config.FailClosed {
							s.Logger.Error("Failed to process response via ICAP, failing closed.", "error", err)
							response, err = s.handleFailedProcessing()
						} else {
							s.Logger.Warn("Failed to process response via ICAP, continuing normally...", "error", err)
						}
					} else {
						if updatedRequest != nil {
							s.Logger.Debug("Processed via ICAP")
							if updatedRequest.ResponseHeaderUpdated {
								response = &extproc.ProcessingResponse{
									Response: &extproc.ProcessingResponse_ResponseHeaders{
										ResponseHeaders: s.calculateHeaderMutation(&currentRequest.Response.Header, &updatedRequest.ResponseHeaders),
									},
								}
							}
							currentRequest = updatedRequest
						}
					}
				}

				(*s.Cache).Set(cacheKey, *currentRequest)

				s.Logger.Debug("HTTP request (response headers)", "request", currentRequest)
			} else {
				s.Logger.Error("Received response body but no matching requests exists, ignoring.", "request_id", cacheKey)
			}
		case req.GetRequestBody() != nil:
			body := req.GetRequestBody()
			s.Logger.Debug("Incoming HTTP request body", "end_of_stream", body.EndOfStream)

			if currentRequest != nil {
				currentRequest.RequestBody = append(currentRequest.RequestBody, body.Body...)
				currentRequest.Request.ContentLength = int64(len(currentRequest.RequestBody))
				s.Logger.Debug("HTTP request (request body)", "request", currentRequest)

				if body.EndOfStream {
					response = &extproc.ProcessingResponse{
						Response: &extproc.ProcessingResponse_RequestBody{
							RequestBody: &extproc.BodyResponse{},
						},
					}
					var updatedRequest *icapprocessor.Request
					var err error
					if (*s.Processor).Config.ProcessRequestBodies {
						updatedRequest, err = (*s.Processor).ProcessRequestViaICAP(stream.Context(), currentRequest)
					}
					if err != nil {
						if (*s.Processor).Config.FailClosed {
							s.Logger.Error("Failed to process request via ICAP, failing closed.", "error", err)
							response, err = s.handleFailedProcessing()
						} else {
							s.Logger.Warn("Failed to process request via ICAP, continuing normally...", "error", err)
						}
					} else {
						if updatedRequest != nil {
							s.Logger.Debug("Processed via ICAP", "request_body_updated", currentRequest.RequestBodyUpdated, "request_headers_updated", currentRequest.RequestHeaderUpdated)

							if currentRequest.RequestHeaderUpdated || currentRequest.RequestBodyUpdated {
								if (*s.Processor).Config.UseImmediateResponse {
									statusCode := extproctype.StatusCode(403)
									if (*s.Processor).Config.ModifiedStatusCode != nil {
										statusCode = extproctype.StatusCode(*(*s.Processor).Config.ModifiedStatusCode)
									}
									s.Logger.Debug("Returning immediate response", "status_code", statusCode.Number())
									response = &extproc.ProcessingResponse{
										Response: &extproc.ProcessingResponse_ImmediateResponse{
											ImmediateResponse: &extproc.ImmediateResponse{
												Status: &extproctype.HttpStatus{
													Code: extproctype.StatusCode(statusCode),
												},
												Body: []byte(""), // We don't really have a configurable body here
											},
										},
									}
								} else {
									response = &extproc.ProcessingResponse{
										Response: &extproc.ProcessingResponse_RequestBody{
											RequestBody: extprocutils.AddBodyStringMutation(string(currentRequest.RequestBody), false),
										},
									}

									var rb *extproc.ProcessingResponse_RequestBody = response.Response.(*extproc.ProcessingResponse_RequestBody)

									if currentRequest.RequestHeaderUpdated {
										headerMutation := s.calculateHeaderMutation(&currentRequest.Request.Header, &updatedRequest.RequestHeaders)
										rb.RequestBody.Response.HeaderMutation = headerMutation.Response.HeaderMutation
									}

									if !currentRequest.RequestBodyUpdated {
										rb.RequestBody.Response.BodyMutation = nil
									}
								}

								currentRequest = updatedRequest
							}
						}
					}
				}

				(*s.Cache).Set(cacheKey, *currentRequest)

			} else {
				s.Logger.Error("Received request body but no matching requests exists, ignoring.", "request_id", cacheKey)
			}
		case req.GetResponseBody() != nil:
			body := req.GetResponseBody()
			s.Logger.Debug("Incoming HTTP response body", "response_body_length", len(body.Body), "end_of_stream", body.EndOfStream)

			if currentRequest != nil {
				currentRequest.ResponseBody = append(currentRequest.ResponseBody[:], body.Body[:]...)
				s.Logger.Debug("Response body", "responseBody", string(currentRequest.ResponseBody))

				if body.EndOfStream {
					var updatedRequest *icapprocessor.Request
					var err error
					if (*s.Processor).Config.ProcessResponseBodies {
						updatedRequest, err = (*s.Processor).ProcessResponseViaICAP(stream.Context(), currentRequest)
					}
					if err != nil {
						if (*s.Processor).Config.FailClosed {
							s.Logger.Error("Failed to process response via ICAP, failing closed.", "error", err)
							response, err = s.handleFailedProcessing()
						} else {
							s.Logger.Warn("Failed to process response via ICAP, continuing normally...", "error", err)
						}
					} else {
						if updatedRequest != nil {
							if currentRequest.ResponseBodyUpdated {
								s.Logger.Debug("Processed via ICAP, body change signaled.", "new_body_length", len(currentRequest.ResponseBody), "new_body", string(currentRequest.ResponseBody))
								if (*s.Processor).Config.UseImmediateResponse {
									statusCode := extproctype.StatusCode(currentRequest.Response.StatusCode)
									if (*s.Processor).Config.ModifiedStatusCode != nil {
										statusCode = extproctype.StatusCode(*(*s.Processor).Config.ModifiedStatusCode)
									}
									s.Logger.Debug("Returning immediate response", "status_code", statusCode.Number(), "response_body_length", len(currentRequest.ResponseBody))
									response = &extproc.ProcessingResponse{
										Response: &extproc.ProcessingResponse_ImmediateResponse{
											ImmediateResponse: &extproc.ImmediateResponse{
												Status: &extproctype.HttpStatus{
													Code: extproctype.StatusCode(statusCode),
												},
												Body: currentRequest.ResponseBody,
											},
										},
									}
								} else {
									bodyMutation := extprocutils.AddBodyStringMutation(string(currentRequest.ResponseBody), false)
									if currentRequest.ResponseHeaderUpdated {
										headerMutation := s.calculateHeaderMutation(&currentRequest.Response.Header, &updatedRequest.ResponseHeaders)
										bodyMutation.Response.HeaderMutation = headerMutation.Response.HeaderMutation
									}
									response = &extproc.ProcessingResponse{
										Response: &extproc.ProcessingResponse_ResponseBody{
											ResponseBody: bodyMutation,
										},
									}
								}
							}
							currentRequest = updatedRequest
						}
					}
				}

				// This is the last of this request
				if body.EndOfStream {
					(*s.Cache).Delete(cacheKey)
					if response == nil {
						response = &extproc.ProcessingResponse{
							Response: &extproc.ProcessingResponse_ResponseBody{
								ResponseBody: &extproc.BodyResponse{},
							},
						}
					}
				} else {
					(*s.Cache).Set(cacheKey, *currentRequest)
				}
			} else {
				s.Logger.Error("Received response body but no matching requests exists, ignoring.", "request_id", cacheKey)
			}
		}

		if err != nil {
			return err
		}

		if response != nil {
			// s.Logger.Debug("Returning response", "response", response)
			if err := stream.Send(response); err != nil {
				s.Logger.Error("Error sending response to Envoy", "error", err)
				return err
			}
		}
	}
}

func (rl *GrpcIcapProcessor) StartServer(port int) error {
	service := NewIcapProcessorCalloutService(rl.IcapProcessorImpl, rl.Cache, rl.Logger)

	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}

	rl.GrpcServer = grpc.NewServer()
	extproc.RegisterExternalProcessorServer(rl.GrpcServer, service)
	reflection.Register(rl.GrpcServer)

	go func() {
		rl.Logger.Info("Starting Envoy gRPC extproc server", "port", port)
		if err := rl.GrpcServer.Serve(lis); err != nil {
			panic(err)
		}
	}()
	return nil
}

func (rl *GrpcIcapProcessor) StopServer() error {
	rl.Logger.Info("Stopping gRPC server")
	rl.GrpcServer.GracefulStop()
	return nil
}

func NewGrpcIcapProcessor(config icapprocessor.IcapProcessorConfig, cache icapprocessor.IcapRequestCache, replyCache icapprocessor.IcapReplyCache, logger *slog.Logger) (*GrpcIcapProcessor, error) {
	impl, err := icapprocessor.NewIcapProcessor(logger, config, &cache, &replyCache)
	if err != nil {
		return nil, err
	}
	return &GrpcIcapProcessor{
		IcapProcessorImpl: *impl,
	}, nil
}
