# Reproducible build of sixrd.o: docker build -f bpf/Dockerfile -o out .
FROM debian:trixie-20251208-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev linux-libc-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY bpf/sixrd.c .
RUN clang -O2 -g -target bpf -I/usr/include/$(uname -m)-linux-gnu -c sixrd.c -o sixrd.o && llvm-strip -g sixrd.o
FROM scratch
COPY --from=build /src/sixrd.o /
