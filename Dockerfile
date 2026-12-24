# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=0.2.0

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" \
    -o /out/subseek-agent ./cmd/subseek-agent

FROM alpine:3.21

RUN apk add --no-cache \
      ca-certificates \
      tzdata \
      nftables \
      iptables \
      ip6tables \
      iperf3 \
    && mkdir -p /etc/subseek-agent /var/lib/subseek-agent/geodata

COPY --from=builder /out/subseek-agent /usr/local/bin/subseek-agent

VOLUME ["/etc/subseek-agent", "/var/lib/subseek-agent"]

ENTRYPOINT ["/usr/local/bin/subseek-agent"]
CMD ["-config", "/etc/subseek-agent/agent.yaml"]
