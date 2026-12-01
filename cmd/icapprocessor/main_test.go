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
	"time"

	"github.com/stretchr/testify/require"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"

	icapclient "github.com/rosmo/icap-client"
)

type TestLogConsumer struct {
	testcontainers.LogConsumer
	Msgs []string // store the logs as a slice of strings
}

func (g TestLogConsumer) Accept(l testcontainers.Log) {
	fmt.Printf("%s", string(l.Content))
	g.Msgs = append(g.Msgs, string(l.Content))
}

var clamavC *testcontainers.DockerContainer
var envoyC *testcontainers.DockerContainer
var icapC *testcontainers.DockerContainer
var icaptestC *testcontainers.DockerContainer
var tunnelC *testcontainers.DockerContainer
var nw *testcontainers.DockerNetwork
var containerLogs TestLogConsumer = TestLogConsumer{
	Msgs: []string{},
}

func startIcapContainer(t *testing.T, ctx context.Context, basePath string, args []string) error {
	var err error
	if icapC != nil {
		err = icapC.Stop(ctx, nil)
		if err != nil {
			return err
		}
		t.Log("ICAP container stopped.")
	}
	// Our container, exposes port 8080 (gRPC)
	// Envoy needs to access this container and its gRPC port
	// Our container needs access to ClamAV container
	icapArgs := []string{"-log-level", "DEBUG"}
	icapArgs = append(icapArgs, args...)
	t.Logf("ICAP processor arguments: %+v", icapArgs)
	icapContainer := []testcontainers.ContainerCustomizer{
		network.WithNetwork([]string{"icapprocessor"}, nw),
		testcontainers.WithExposedPorts("8080/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("Starting Envoy gRPC extproc server"),
			wait.ForListeningPort("8080/tcp"),
		),
		testcontainers.WithDockerfile(testcontainers.FromDockerfile{
			Context:    basePath,
			Dockerfile: "Dockerfile",
			BuildArgs:  map[string]*string{},
		}),
		testcontainers.WithCmd(icapArgs...),
		testcontainers.WithEnv(map[string]string{
			"GOOGLE_PROJECT": "test-project",
		}),
		testcontainers.WithLogConsumerConfig(&testcontainers.LogConsumerConfig{
			Opts:      []testcontainers.LogProductionOption{},
			Consumers: []testcontainers.LogConsumer{containerLogs},
		}),
	}

	t.Log("Starting icap container")
	icapC, err = testcontainers.Run(ctx, "", icapContainer...)
	return err
}

func startTestIcapContainer(t *testing.T, ctx context.Context, basePath string, args []string) error {
	var err error
	if icaptestC != nil {
		err = icaptestC.Stop(ctx, nil)
		if err != nil {
			return err
		}
		t.Log("ICAP test server container stopped.")
	}
	// Sample ICAP test server container
	icapArgs := []string{"1345"}
	icapArgs = append(icapArgs, args...)
	t.Logf("ICAP test server arguments: %+v", icapArgs)
	icaptestContainer := []testcontainers.ContainerCustomizer{
		network.WithNetwork([]string{"icaptestserver"}, nw),
		testcontainers.WithExposedPorts("1345/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("ICAP test server running "),
			wait.ForListeningPort("1345/tcp"),
		),
		testcontainers.WithDockerfile(testcontainers.FromDockerfile{
			Context:    path.Join(basePath, "cmd/icaptestserver"),
			Dockerfile: "Dockerfile",
			BuildArgs:  map[string]*string{},
		}),
		testcontainers.WithCmd(icapArgs...),
		testcontainers.WithEnv(map[string]string{}),
		testcontainers.WithLogConsumerConfig(&testcontainers.LogConsumerConfig{
			Opts:      []testcontainers.LogProductionOption{},
			Consumers: []testcontainers.LogConsumer{containerLogs},
		}),
	}

	t.Log("Starting icap test server container")
	icapC, err = testcontainers.Run(ctx, "", icaptestContainer...)
	return err
}

func setup(t *testing.T, basePath string) {
	var err error

	ctx := context.TODO()

	nw, err = network.New(ctx)
	require.NoError(t, err)

	// ClamAV with c-icap, exposes port 1344
	clamavContainer := []testcontainers.ContainerCustomizer{
		network.WithNetwork([]string{"clamav"}, nw),
		testcontainers.WithExposedPorts("1344/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("Starting c-icap"),
			wait.ForListeningPort("1344/tcp"),
		),
		testcontainers.WithDockerfile(testcontainers.FromDockerfile{
			Context:    path.Join(basePath, "tests"),
			Dockerfile: "Dockerfile.icap",
			BuildArgs:  map[string]*string{},
		}),
		testcontainers.WithLogConsumerConfig(&testcontainers.LogConsumerConfig{
			Opts:      []testcontainers.LogProductionOption{},
			Consumers: []testcontainers.LogConsumer{containerLogs},
		}),
	}

	t.Log("Starting clamav container")
	clamavC, err = testcontainers.Run(ctx, "", clamavContainer...)
	require.NoError(t, err)

	time.Sleep(60 * time.Second)

	err = startIcapContainer(t, ctx, basePath, []string{"-icap-url", "icap://clamav:1344/avscan", "-immediate-response=false"})
	require.NoError(t, err)

	t.Log("Starting envoy container")
	// Envoy container, exposes port 8081
	envoyC, err = testcontainers.Run(
		ctx, "envoyproxy/envoy:v1.37-latest",
		network.WithNetwork([]string{"envoy"}, nw),
		testcontainers.WithExposedPorts("8081/tcp"),
		testcontainers.WithFiles(testcontainers.ContainerFile{
			HostFilePath:      path.Join(basePath, "tests", "envoy.yaml"),
			ContainerFilePath: "/etc/envoy/envoy.yaml",
			FileMode:          0o755,
		}),
		testcontainers.WithWaitStrategy(
			wait.ForLog("starting main dispatch loop"),
			wait.ForListeningPort("8081/tcp"),
		),
		testcontainers.WithLogConsumerConfig(&testcontainers.LogConsumerConfig{
			Opts:      []testcontainers.LogProductionOption{},
			Consumers: []testcontainers.LogConsumer{containerLogs},
		}),
	)
	require.NoError(t, err)
}

func testEndToEndImmediateReply(t *testing.T, basePath string) {
	var err error
	ctx := context.TODO()

	err = startIcapContainer(t, ctx, basePath, []string{"-icap-url", "icap://clamav:1344/avscan", "-immediate-response=true", "-override-modified-status=418"})
	require.NoError(t, err)

	envoyHost, err := envoyC.Host(ctx)
	require.NoError(t, err)

	envoyPort, err := envoyC.MappedPort(ctx, "8081")
	require.NoError(t, err)

	foundUrl := fmt.Sprintf("http://%s/eicar.com", net.JoinHostPort(envoyHost, envoyPort.Port()))
	t.Logf("Infected URL: %s", foundUrl)
	foundResp, err := http.Get(foundUrl)
	require.NoError(t, err)
	foundRespBody, err := io.ReadAll(foundResp.Body)
	require.Contains(t, string(foundRespBody), "VIRUS FOUND")
	require.Equal(t, 418, foundResp.StatusCode)

	notFoundUrl := fmt.Sprintf("http://%s/", net.JoinHostPort(envoyHost, envoyPort.Port()))
	t.Logf("Non-infected URL: %s", notFoundUrl)
	notFoundResp, err := http.Get(notFoundUrl)
	require.NoError(t, err)
	notFoundRespBody, err := io.ReadAll(notFoundResp.Body)
	require.Contains(t, string(notFoundRespBody), "Hello World")
	require.Equal(t, 200, notFoundResp.StatusCode)
}

func testEndToEnd(t *testing.T, basePath string) {
	ctx := context.TODO()

	envoyHost, err := envoyC.Host(ctx)
	require.NoError(t, err)

	envoyPort, err := envoyC.MappedPort(ctx, "8081")
	require.NoError(t, err)

	foundUrl := fmt.Sprintf("http://%s/eicar.com", net.JoinHostPort(envoyHost, envoyPort.Port()))
	t.Logf("Infected URL: %s", foundUrl)
	foundResp, err := http.Get(foundUrl)
	require.NoError(t, err)
	foundRespBody, err := io.ReadAll(foundResp.Body)
	require.Contains(t, string(foundRespBody), "VIRUS FOUND")
	require.Equal(t, 200, foundResp.StatusCode)

	notFoundUrl := fmt.Sprintf("http://%s/", net.JoinHostPort(envoyHost, envoyPort.Port()))
	t.Logf("Non-infected URL: %s", notFoundUrl)
	notFoundResp, err := http.Get(notFoundUrl)
	require.NoError(t, err)
	notFoundRespBody, err := io.ReadAll(notFoundResp.Body)
	require.Contains(t, string(notFoundRespBody), "Hello World")
	require.Equal(t, 200, notFoundResp.StatusCode)
}

func testIcapOptionsReply(t *testing.T, basePath string) {
	ctx := context.TODO()

	clamavHost, err := clamavC.Host(ctx)
	require.NoError(t, err)

	clamavPort, err := clamavC.MappedPort(ctx, "1344")
	require.NoError(t, err)

	client, err := icapclient.NewClient(icapclient.WithICAPConnectionTimeout(5 * time.Second))
	require.NoError(t, err)

	icapUrl := fmt.Sprintf("icap://%s/avscan", net.JoinHostPort(clamavHost, clamavPort.Port()))
	t.Logf("ICAP URL: %s", icapUrl)

	req, err := icapclient.NewRequest(ctx, icapclient.MethodOPTIONS, icapUrl, nil, nil)
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Logf("Response: %+v", resp)
}

func testProcessorConnection(t *testing.T, baesPath string) {
	ctx := context.TODO()

	icapHost, err := icapC.Host(ctx)
	require.NoError(t, err)

	icapPort, err := icapC.MappedPort(ctx, "8080")
	require.NoError(t, err)

	icapProcessorHost := net.JoinHostPort(icapHost, icapPort.Port())
	t.Logf("ICAP processor: %s", icapProcessorHost)
	conn, err := net.Dial("tcp", icapProcessorHost)
	require.NoError(t, err)
	defer conn.Close()
}

func testEndToEndImmediateReplyRequests(t *testing.T, basePath string) {
	var err error
	ctx := context.TODO()

	err = startIcapContainer(t, ctx, basePath, []string{"-icap-url", "icap://clamav:1344/avscan", "-immediate-response=true", "-override-modified-status=418", "-process-response-bodies=false", "-process-request-bodies=true"})
	require.NoError(t, err)

	envoyHost, err := envoyC.Host(ctx)
	require.NoError(t, err)

	envoyPort, err := envoyC.MappedPort(ctx, "8081")
	require.NoError(t, err)

	foundUrl := fmt.Sprintf("http://%s/", net.JoinHostPort(envoyHost, envoyPort.Port()))
	t.Logf("Infected upload URL: %s", foundUrl)
	foundResp, err := http.Post(foundUrl, "application/octet-stream", strings.NewReader(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`))
	require.NoError(t, err)
	require.Equal(t, 403, foundResp.StatusCode)

	notFoundUrl := fmt.Sprintf("http://%s/", net.JoinHostPort(envoyHost, envoyPort.Port()))
	t.Logf("Non-infected upload URL: %s", notFoundUrl)
	notFoundResp, err := http.Post(notFoundUrl, "application/octet-stream", strings.NewReader("Hello World"))
	require.NoError(t, err)
	notFoundRespBody, err := io.ReadAll(notFoundResp.Body)
	require.Contains(t, string(notFoundRespBody), "Hello World")
	require.Equal(t, 200, notFoundResp.StatusCode)
}

func TestMain(t *testing.T) {
	currentPath, err := os.Getwd()
	require.NoError(t, err)

	basePath := path.Join(currentPath, "..", "..")

	setup(t, basePath)
	defer func() {
		testcontainers.CleanupContainer(t, envoyC)
		testcontainers.CleanupContainer(t, clamavC)
		testcontainers.CleanupContainer(t, icapC)
		if icaptestC != nil {
			testcontainers.CleanupContainer(t, icaptestC)
		}
		if tunnelC != nil {
			testcontainers.CleanupContainer(t, tunnelC)
		}

		for log := range containerLogs.Msgs {
			t.Log(log)
		}
	}()

	// Test that the ICAP clamav server is running
	testIcapOptionsReply(t, basePath)

	// Test that the ICAP processor can be connected to
	testProcessorConnection(t, basePath)

	// Test HTTP/2 cleartext tunneling
	// testTunneling(t, basePath)

	// End to end tests
	testEndToEnd(t, basePath)
	testEndToEndImmediateReply(t, basePath)

	// End to end tests with request inspection (not supported by c-icap)
	// testEndToEndImmediateReplyRequests(t, basePath)
}
