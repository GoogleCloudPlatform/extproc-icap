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
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

type TestLogConsumer struct {
	testcontainers.LogConsumer
	Msgs []string // store the logs as a slice of strings
}

func (g TestLogConsumer) Accept(l testcontainers.Log) {
	g.Msgs = append(g.Msgs, string(l.Content))
}

func TestMain(t *testing.T) {
	ctx := context.Background()
	currentPath, err := os.Getwd()
	require.NoError(t, err)

	nw, err := network.New(ctx)
	if err != nil {
		t.Fatalf("failed to create network: %s", err)
	}
	defer nw.Remove(ctx)

	// ClamAV with c-icap, exposes port 1344
	clamavContainer := []testcontainers.ContainerCustomizer{
		network.WithNetwork([]string{"clamav"}, nw),
		testcontainers.WithExposedPorts("1344/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForListeningPort("1344/tcp"),
			wait.ForLog("Starting c-icap"),
		),
		testcontainers.WithDockerfile(testcontainers.FromDockerfile{
			Context:    path.Join(currentPath, "..", "..", "tests"),
			Dockerfile: "Dockerfile.icap",
			BuildArgs:  map[string]*string{},
		}),
	}

	t.Log("Running clamav container")
	clamavC, err := testcontainers.Run(ctx, "", clamavContainer...)
	require.NoError(t, err)

	g := TestLogConsumer{
		Msgs: []string{},
	}

	// Our container, exposes port 8080 (gRPC)
	// Envoy needs to access this container and its gRPC port
	// Our container needs access to ClamAV container
	icapContainer := []testcontainers.ContainerCustomizer{
		network.WithNetwork([]string{"icapprocessor"}, nw),
		testcontainers.WithExposedPorts("8080/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForListeningPort("8080/tcp"),
			wait.ForLog("Starting Envoy gRPC extproc server"),
		),
		testcontainers.WithDockerfile(testcontainers.FromDockerfile{
			Context:    path.Join(currentPath, "..", ".."),
			Dockerfile: "Dockerfile",
			BuildArgs:  map[string]*string{},
		}),
		testcontainers.WithCmd("-icap-url", "icap://clamav:1344/avscan"),
		testcontainers.WithEnv(map[string]string{
			"GOOGLE_PROJECT": "test-project",
		}),
		testcontainers.WithLogConsumerConfig(&testcontainers.LogConsumerConfig{
			Opts:      []testcontainers.LogProductionOption{},
			Consumers: []testcontainers.LogConsumer{g},
		}),
	}

	t.Log("Running icap container")
	icapC, err := testcontainers.Run(ctx, "", icapContainer...)
	require.NoError(t, err)

	t.Log("Running envoy container")
	// Envoy container, exposes port 8081
	envoyC, err := testcontainers.Run(
		ctx, "envoyproxy/envoy:v1.37-latest",
		network.WithNetwork([]string{"envoy"}, nw),
		testcontainers.WithFiles(testcontainers.ContainerFile{
			HostFilePath:      path.Join(currentPath, "..", "..", "tests", "envoy.yaml"),
			ContainerFilePath: "/etc/envoy/envoy.yaml",
			FileMode:          0o755,
		}),
		testcontainers.WithExposedPorts("8081/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForListeningPort("8081/tcp"),
			wait.ForLog("starting main dispatch loop"),
		),
	)
	require.NoError(t, err)

	envoyHost, err := envoyC.Host(ctx)
	require.NoError(t, err)

	envoyPort, err := envoyC.MappedPort(ctx, "8081")
	require.NoError(t, err)

	resp, err := http.Get(fmt.Sprintf("http://%s/", net.JoinHostPort(envoyHost, envoyPort.Port())))
	require.NoError(t, err)
	respBody, err := io.ReadAll(resp.Body)
	require.Contains(t, string(respBody), "Hello World")

	resp, err = http.Get(fmt.Sprintf("http://%s/eicar.com", net.JoinHostPort(envoyHost, envoyPort.Port())))
	require.NoError(t, err)
	respBody, err = io.ReadAll(resp.Body)
	require.Contains(t, string(respBody), "VIRUS FOUND")

	t.Log(strings.Join(g.Msgs, "\n"))

	testcontainers.CleanupContainer(t, envoyC)
	testcontainers.CleanupContainer(t, clamavC)
	testcontainers.CleanupContainer(t, icapC)
}
