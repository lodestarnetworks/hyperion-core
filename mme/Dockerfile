# Hyperion MME container image (static binary on distroless, non-root).
# The host must provide kernel SCTP (modprobe sctp) for S1-MME.
ARG GO_VERSION=1.24
FROM golang:${GO_VERSION} AS build
WORKDIR /src
COPY go.mod VERSION ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=
ARG COMMIT=unknown
RUN v="${VERSION:-$(cat VERSION)}" \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${v} -X main.commit=${COMMIT}" -o /out/hyperion-mme ./cmd/hyperion-mme \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/hyperion-sim ./cmd/hyperion-sim

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/hyperion-mme /out/hyperion-sim /usr/local/bin/
COPY LICENSE /usr/share/doc/hyperion-mme/LICENSE
COPY third_party/ /usr/share/doc/hyperion-mme/third_party/
ENV HYPERION_MME_CONFIG=/etc/hyperion-mme/config.json \
    HYPERION_MME_STATE_DIR=/var/lib/hyperion-mme
EXPOSE 36412/sctp 2123/udp 8443/tcp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hyperion-mme"]
CMD ["run"]
