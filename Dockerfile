# syntax=docker/dockerfile:1

FROM rust:1.99.1-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends cmake && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY Cargo.toml Cargo.lock build.rs ./
COPY vendor/ vendor/
COPY tests/support/ tests/support/
COPY src/ src/
COPY LICENSE THIRD_PARTY_NOTICES.md ./
COPY licenses/ licenses/

ARG TARGETARCH
ARG CARGO_BUILD_JOBS=default
ARG BLAZECORE_RELEASE_TAG=
ARG BLAZECORE_BUILD_REVISION=
ARG BLAZECORE_DISTRIBUTION_VERSION=
RUN --mount=type=cache,id=blazecore-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=blazecore-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=blazecore-release-${TARGETARCH},target=/build/target,sharing=locked \
    cargo build --locked --release --bin blazecore && \
    cp target/release/blazecore /build/blazecore

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY --from=build /build/blazecore /usr/local/bin/blazecore
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/blazecore/
COPY licenses/ /usr/share/doc/blazecore/licenses/

WORKDIR /etc/blazecore
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/blazecore"]
CMD ["/etc/blazecore/config.json"]
