# Copyright 2025 Google LLC. This software is provided as-is, without warranty or representation
# for any use or purpose. Your use of it is subject to your agreement with Google.

FROM golang:1.27-alpine AS build

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download
COPY . .

# Build the Go application
RUN cd cmd/icapprocessor && CGO_ENABLED=0 GOOS=linux go build -o icapprocessor .

FROM alpine:3
WORKDIR /app
COPY --from=build /app/cmd/icapprocessor/icapprocessor .
RUN chmod +x /app/icapprocessor
RUN apk --no-cache add ca-certificates tzdata

ENTRYPOINT ["/app/icapprocessor"]