FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$(cat VERSION)" -o /basic-scanner ./cmd/basic-scanner
RUN mkdir /out

FROM gcr.io/distroless/static-debian12
COPY --from=build /basic-scanner /basic-scanner
COPY --from=build --chown=1000:1000 /out /out
USER 1000:1000
ENTRYPOINT ["/basic-scanner"]
