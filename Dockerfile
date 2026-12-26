# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Needs the protocol repository as a named context:
#   docker build --build-context protocol=../patrolon-protocol .
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH VERSION=0.0.1
WORKDIR /src/patrolon-core
# The named build context, not a stage.
# hadolint ignore=DL3022
COPY --from=protocol . /src/patrolon-protocol
COPY go.mod go.sum ./
RUN go mod download
COPY src ./src
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/patrolon-core ./src/cmd/core \
    && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/patrolon-core /patrolon-core
# Holds the master key; a named volume mounted here inherits the ownership.
COPY --from=build --chown=65532:65532 /out/data /var/lib/patrolon
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-interval=1s --start-period=30s --retries=3 CMD ["/patrolon-core", "healthcheck"]
ENTRYPOINT ["/patrolon-core"]
CMD ["serve"]
