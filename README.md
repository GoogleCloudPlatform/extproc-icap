# Envoy extproc ICAP processor

![Tests passing](https://github.com/github/docs/actions/workflows/test.yml/badge.svg)

## What is it?

This project provides a way to integrate Envoy's External Processing ([extproc](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter))
feature with an Internet Content Adaptation Protocol ([ICAP](https://en.wikipedia.org/wiki/Internet_Content_Adaptation_Protocol)) server. It allows both for inspecting 
request headers and body and response headers and body. Common use cases are virus/malware scanning or Data Loss Protection.

## What can I use it with?

You can use it with:

- Open source Envoy proxy (see sample configuration in [tests/envoy.yaml](tests/envoy.yaml))
- Google Cloud [Secure Web Proxy](https://docs.cloud.google.com/secure-web-proxy/docs/overview) via [Service Extensions](https://docs.cloud.google.com/service-extensions/docs/swp-extensions-overview)
- Google Cloud [Application Load Balancer](https://docs.cloud.google.com/load-balancing/docs/application-load-balancer) via [Service Extensions](https://docs.cloud.google.com/service-extensions/docs/lb-extensions-overview)

## Building

A sample [`Dockerfile`](Dockerfile) has been provided.

You can also install the binary via:

```sh
go install github.com/GoogleCloudPlatform/extproc-icap/cmd/icapprocessor
```

## Deploying

You can deploy the built container as Cloud Run function (see Terraform example). An example
`extproc` configuration for Envoy can be found in [`tests/envoy.yaml`](tests/envoy.yaml).d

## Configuration

The binary accepts the following parameters:

```sh
Usage of icapprocessor:
  -cache-request-replies
    	Cache request processing replies (REQMOD)
  -cache-response-replies
    	Cache response processing replies (RESPMOD) (default true)
  -fail-closed
    	Failed closed on any ICAP errors (default true)
  -icap-authentication
    	Add authentication to calls to ICAP server (service account bearer token)
  -icap-timeout duration
    	ICAP server timeout in seconds (default 1s)
  -icap-tunneling
    	Tunnel ICAP connections through HTTP/2 h2c
  -icap-url string
    	ICAP URL (icap://<host>:<port>/<path>)
  -ignore-request-headers string
    	List of headers ignored by request modification (separated by comma)
  -ignore-response-headers string
    	List of headers ignored by response modification (separated by comma)
  -immediate-response
    	Use immediate response return (default true)
  -log-level string
    	Set log level (DEBUG, INFO, WARN, ERROR) (default "INFO")
  -override-modified-status int
    	Override status code on response (only when using immediate response)
  -port int
    	Port to listen to (default 8080)
  -process-request-bodies
    	Process request bodies (REQMOD)
  -process-request-headers
    	Process request headers (REQMOD)
  -process-response-bodies
    	Process response bodies (RESPMOD) (default true)
  -process-response-headers
    	Process response headers (RESPMOD)
  -project string
    	Google Cloud project ID
  -reply-cache-capacity int
    	Maximum capacity of the ICAP reply cache (default 1000)
  -reply-cache-lifetime duration
    	Cache lifetime of ICAP replies (default 10m0s)
  -request-cache-lifetime duration
    	Request cache lifetime (ie. maximum duration of request lifetime + processing duration) (default 10m0s)
```

You can also set `-project` and `-icap-url` via `GOOGLE_PROJECT` and `ICAP_URL` environment
parameters.

## Terraform example

A Terraform deployment example has been provided in [`terraform/`](terraform/).

## Testing

To run the test suite:

```sh
go test ./... -v
```

The test suite requires Docker or compatible container platform and runs [Envoy](https://www.envoyproxy.io/), 
[clamav](https://www.clamav.net) with [c-icap server](https://github.com/c-icap/c-icap-server) and the 
`icapprocessor` container itself.

There is also a [ICAP test server](cmd/icaptestserver/) included for experimenting.

## Security

Eligibility for the [Google Open Source Software Vulnerability Rewards Program](https://bughunters.google.com/open-source-security) is 
determined by the [Google Open Source Software Vulnerability Reward Program Rules](https://bughunters.google.com/about/rules/open-source/google-open-source-software-vulnerability-reward-program-rules).