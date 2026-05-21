# Standalone Go DNS API

Backend ini adalah versi paling ringan untuk target full-access:

- tanpa API key pihak ketiga
- tanpa dependency Go eksternal
- cek DNS langsung via UDP/53
- default resolver: `180.131.144.144,180.131.145.145`
- output: `active`, `blocked`, `unknown`, `invalid_domain`, `nxdomain`

## Run

```bash
go run ./cmd/domain-dns-api
```

## Build

```bash
go build -o domain-dns-api ./cmd/domain-dns-api
./domain-dns-api
```

## Env

```txt
ADDR=:8080
DNS_SERVERS=180.131.144.144,180.131.145.145
DNS_TIMEOUT=5s
CHECK_TIMEOUT=30s
CACHE_TTL=5m
CONCURRENCY=100
MAX_BULK_DOMAINS=0
ALLOWED_ORIGINS=*
ADMIN_API_KEY=change-this-long-random-secret
```

`MAX_BULK_DOMAINS=0` berarti tidak ada limit bulk dari aplikasi.
