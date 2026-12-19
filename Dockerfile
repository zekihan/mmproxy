FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:4e7a11d248b16260caa034237b6215aeafa85cb8014fd8617b09f3456fd332ad AS build
WORKDIR /src
COPY go.mod *.go LICENSE LICENSE-Go ./
ARG TARGETOS TARGETARCH VERSION=dev
RUN apt-get update \
    && apt-get install --yes --no-install-recommends libcap2-bin \
    && rm -rf /var/lib/apt/lists/*
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /mmproxy . \
    && setcap cap_net_admin=ep /mmproxy

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/zekihan/mmproxy" \
      org.opencontainers.image.title="mmproxy" \
      org.opencontainers.image.description="Event-driven Linux PROXY protocol relay" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /mmproxy /usr/local/bin/mmproxy
COPY LICENSE /LICENSE
COPY LICENSE-Go /LICENSE-Go
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/mmproxy"]
