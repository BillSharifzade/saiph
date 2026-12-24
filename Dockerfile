# The backend, with the agents it hands out to devices. Works with and without
# BuildKit.
#
#   docker build -t saiph .
#   docker cp "$(docker create saiph)":/usr/share/saiph/agents dist   # only the agents

FROM rust:1.99.1-bookworm AS build
# zig links the Linux agent against an old glibc, so that one program runs on
# every distribution since 2018. mingw does the same job for Windows.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 python3-pip cmake \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --break-system-packages --no-cache-dir ziglang==0.15.2 cargo-zigbuild==0.20.1 \
 && rustup target add x86_64-pc-windows-gnu
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY packaging/linux packaging/linux
COPY packaging/windows packaging/windows
COPY crates crates
# How many files to compile at once. Each takes up to 1.5 GB of memory.
ARG JOBS=4
# One step, so that the build directory never becomes part of a layer.
RUN export CARGO_BUILD_JOBS="$JOBS" \
 && cargo build --release --locked -p saiph-server \
 && cargo zigbuild --release --locked -p saiph-agent --target x86_64-unknown-linux-gnu.2.28 \
 && cargo build --release --locked -p saiph-agent --target x86_64-pc-windows-gnu \
 && mkdir -p /out/agents/linux-x86_64 /out/agents/windows-x86_64 /out/data \
 && mv target/release/saiph-server /out/ \
 && mv target/x86_64-unknown-linux-gnu/release/saiph-agent /out/agents/linux-x86_64/ \
 && mv target/x86_64-pc-windows-gnu/release/saiph-agent.exe /out/agents/windows-x86_64/ \
 && rm -rf target

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/saiph-server /usr/bin/
COPY --from=build /out/agents /usr/share/saiph/agents
COPY --from=build --chown=nonroot:nonroot /out/data /var/lib/saiph-server
COPY packaging/docker/server.toml /etc/saiph/server.toml
VOLUME /var/lib/saiph-server
EXPOSE 8080 8443
HEALTHCHECK --start-period=30s --start-interval=2s CMD ["saiph-server", "healthcheck"]
ENTRYPOINT ["saiph-server"]
CMD ["serve"]
