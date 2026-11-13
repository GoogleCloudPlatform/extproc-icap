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
FROM golang:1.27-alpine AS build

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download
COPY . .

# Build the Go application
RUN cd cmd/icaptestserver && CGO_ENABLED=0 GOOS=linux go build -o icapprocessor .

FROM alpine:3
WORKDIR /app
COPY --from=build /app/cmd/icaptestserver/icaptestserver .
RUN chmod +x /app/icaptestserver
RUN apk --no-cache add ca-certificates tzdata

ENTRYPOINT ["/app/icaptestserver"]