// Copyright 2024 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package utils

import (
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	structpb "google.golang.org/protobuf/types/known/structpb"
)

type GRPCCalloutService struct {
	extproc.UnimplementedExternalProcessorServer
}

const DYNAMIC_FORWARDING_METADATA_NAMESPACE string = "com.example.request_info"

// AddDynamicForwardingMetadata creates a Struct with expected Dynamic Forwarding
// key and format with provided ip and port.
func AddDynamicForwardingMetadata(requestId string) (*structpb.Struct, error) {
	return structpb.NewStruct(map[string]any{
		DYNAMIC_FORWARDING_METADATA_NAMESPACE: map[string]any{
			"id": requestId,
		},
	})
}

// AddBodyStringMutation creates a BodyResponse with the given body content.
// It allows clearing the route cache.
func AddBodyStringMutation(body string, clearRouteCache bool) *extproc.BodyResponse {
	bodyMutation := &extproc.BodyMutation{
		Mutation: &extproc.BodyMutation_Body{
			Body: []byte(body),
		},
	}

	bodyResponse := &extproc.BodyResponse{
		Response: &extproc.CommonResponse{
			BodyMutation:    bodyMutation,
			ClearRouteCache: clearRouteCache,
		},
	}

	return bodyResponse
}

// AddBodyClearMutation creates a BodyResponse that clears the body.
// It allows clearing the route cache.
func AddBodyClearMutation(clearRouteCache bool) *extproc.BodyResponse {
	bodyMutation := &extproc.BodyMutation{
		Mutation: &extproc.BodyMutation_ClearBody{
			ClearBody: true,
		},
	}

	bodyResponse := &extproc.BodyResponse{
		Response: &extproc.CommonResponse{
			BodyMutation:    bodyMutation,
			ClearRouteCache: clearRouteCache,
		},
	}

	return bodyResponse
}
