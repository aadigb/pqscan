FROM golang:1.27.4-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/pqscan ./cmd/pqscan

FROM debian:bookworm-slim
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/pqscan /usr/local/bin/pqscan
COPY data /data
ENV PORT=8080 DATA_DIR=/data
EXPOSE 8080
USER nobody
ENTRYPOINT ["pqscan"]
