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
	"fmt"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"time"

	"github.com/egirna/icap"
)

type IcapTestServer struct {
	icap.Handler
}

func (i IcapTestServer) ServeICAP(w icap.ResponseWriter, r *icap.Request) {

	fmt.Printf("Endpoint URL: %s\n", r.URL.Path)
	if r.URL.Path == "/echo" && r.Request != nil {
		w.WriteHeader(200, r.Request, false)
	}

	// Edits request headers
	if r.URL.Path == "/reqheaders" && r.Request != nil {
		newHeader := http.Header{}
		for k, v := range r.Request.Header {
			switch {
			case strings.ToLower(k) == "x-evil":
			default:
				newHeader[k] = v
			}
		}
		requestOut := r.Request
		newHeader["X-Good"] = []string{"1"}
		requestOut.Header = newHeader

		reqStr, err := httputil.DumpRequest(r.Request, true)
		if err != nil {
			panic(err)
		}
		fmt.Printf("Request %s\n%s\n\n", strings.Repeat("=", 70), string(reqStr))

		w.WriteHeader(200, requestOut, false)
	}

	// Edit request body and headers
	if r.URL.Path == "/reqbody" && r.Request != nil {
		reqStr, err := httputil.DumpRequest(r.Request, true)
		if err != nil {
			panic(err)
		}
		fmt.Printf("Request %s\n%s\n\n", strings.Repeat("=", 70), string(reqStr))

		newHeader := http.Header{}
		for k, v := range r.Request.Header {
			switch {
			case strings.ToLower(k) == "x-evil":
			default:
				newHeader[k] = v
			}
		}
		newHeader["X-Good"] = []string{"1"}
		r.Request.Header = newHeader
		w.WriteHeader(200, r.Request, true)
		w.Write([]byte("Edited body"))
	}

	// Edit response headers
	if r.URL.Path == "/respheaders" && r.Response != nil {
		newHeader := http.Header{}
		for k, v := range r.Response.Header {
			switch {
			case strings.ToLower(k) == "content-length":
			case strings.ToLower(k) == "x-evil":
			default:
				newHeader[k] = v
			}
		}
		responseOut := r.Response
		newHeader["X-Good"] = []string{"1"}
		responseOut.Header = newHeader

		respStr, err := httputil.DumpResponse(r.Response, true)
		if err != nil {
			panic(err)
		}
		fmt.Printf("Response %s\n%s\n\n", strings.Repeat("=", 70), string(respStr))

		w.WriteHeader(200, responseOut, false)
	}

	// Edits response body and headers
	if r.URL.Path == "/respbody" && r.Response != nil {
		newHeader := http.Header{}
		for k, v := range r.Response.Header {
			switch {
			case strings.ToLower(k) == "content-length":
			case strings.ToLower(k) == "x-evil":
			default:
				newHeader[k] = v
			}
		}
		responseOut := r.Response
		newHeader["X-Good"] = []string{"1"}

		responseOut.Header = newHeader

		respStr, err := httputil.DumpResponse(r.Response, true)
		if err != nil {
			panic(err)
		}
		fmt.Printf("Response %s\n%s\n\n", strings.Repeat("=", 70), string(respStr))

		w.WriteHeader(200, responseOut, true)
		w.Write([]byte("Edited response"))
		fmt.Printf("\n")
	}
}

func main() {
	port := "1344"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	server := icap.Server{
		Addr:         fmt.Sprintf(":%s", port),
		Handler:      IcapTestServer{},
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		DebugLevel:   42,
	}
	fmt.Printf("ICAP test server running on port %s\n", port)
	_ = server.ListenAndServe()
}
