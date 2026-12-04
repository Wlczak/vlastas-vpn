# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine3.24 AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/vlastas-vpn .
RUN mkdir -m 0700 /data && mkdir -m 1777 /runtime-tmp

FROM scratch
LABEL org.opencontainers.image.title="Vlasta's VPN" \
      org.opencontainers.image.source="https://github.com/Wlczak/vlastas-vpn"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=10001:10001 /data /data
COPY --from=build /runtime-tmp /tmp
COPY --from=build /out/vlastas-vpn /vlastas-vpn
USER 10001:10001
ENV GIN_MODE=release \
    VVPN_API_ADDR=0.0.0.0:8080 \
    VVPN_DB_PATH=/data/state.db \
    VVPN_ALLOW_INSECURE_HTTP=false
VOLUME ["/data"]
EXPOSE 8080/tcp 51821/udp
STOPSIGNAL SIGTERM
ENTRYPOINT ["/vlastas-vpn"]
