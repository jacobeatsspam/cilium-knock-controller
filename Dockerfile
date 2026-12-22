FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build

RUN apk add --no-cache make
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY Makefile ./
COPY cmd/ cmd/
COPY internal/ internal/

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH make build

FROM scratch

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="cilium-knock-controller" \
      org.opencontainers.image.source="https://github.com/jacobeatsspam/cilium-knock-controller" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION" \
      org.opencontainers.image.licenses="MIT"

COPY LICENSE /LICENSE
COPY --from=build /src/bin/cilium-knock-controller /controller

USER 65532:65532
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["/controller"]
