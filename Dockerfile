FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/tracker-api ./cmd/tracker-api && \
    CGO_ENABLED=0 go build -trimpath -o /out/tracker-admin ./cmd/tracker-admin

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 tracker
COPY --from=build /out/ /app/
USER tracker
EXPOSE 18088
CMD ["/app/tracker-api"]
