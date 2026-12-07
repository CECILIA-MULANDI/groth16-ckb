FROM ubuntu:24.04@sha256:9a04f13b3f80ef056361e30868593b1cfd2279fe19e4081cb93a90bf56819d6a AS ubuntu

FROM ubuntu AS toolchain

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl build-essential \
        gcc-riscv64-unknown-elf=13.2.0-11ubuntu1+12 \
        binutils-riscv64-unknown-elf=2.42-1ubuntu1+6 \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="/root/.cargo/bin:${PATH}" \
    CC_riscv64imac_unknown_none_elf=/usr/bin/riscv64-unknown-elf-gcc \
    AR_riscv64imac_unknown_none_elf=/usr/bin/riscv64-unknown-elf-ar

WORKDIR /build/script
COPY script/rust-toolchain.toml ./
RUN curl -fsSLo /tmp/rustup-init https://static.rust-lang.org/rustup/archive/1.28.2/x86_64-unknown-linux-gnu/rustup-init \
    && echo '20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c  /tmp/rustup-init' | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --profile minimal --default-toolchain none \
    && rm /tmp/rustup-init
RUN --mount=type=cache,target=/root/.rustup/downloads rustc --version

# gcc (pinned above via CC_/AR_riscv64imac_unknown_none_elf) is the compiler of
# record: it produces the committed code_hash in script/CODE_HASH. clang-18 is
# installed only to satisfy ckb-std's build-time Clang probe, not to compile the
# verifier. clang builds ckb-std's libc.c (memcpy/memset) ~3M cycles cheaper, but
# switching the verifier to clang would change the on-chain code_hash, so that
# tradeoff is tracked separately -- do not "fix" it by swapping CC here.
RUN apt-get update && apt-get install -y --no-install-recommends clang-18 \
    && rm -rf /var/lib/apt/lists/*
ENV CLANG=/usr/bin/clang-18

FROM toolchain AS verifier
COPY script/ ./
COPY scripts/build-ckb-script.sh /build/scripts/
RUN --mount=type=cache,id=groth16-registry,target=/root/.cargo/registry,sharing=locked \
    /build/scripts/build-ckb-script.sh

FROM verifier AS benchmark-build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY host/ host/
COPY integration-tests/ integration-tests/
# Use the verifier's pinned Rust toolchain for the native benchmark as well.
COPY script/rust-toolchain.toml ./
RUN --mount=type=cache,id=groth16-registry,target=/root/.cargo/registry,sharing=locked \
    CARGO_PROFILE_TEST_DEBUG=0 cargo test --locked -p integration-tests --test cycles --no-run \
    && find target/debug/deps -type f -name 'cycles-*' -executable -exec cp {} /tmp/cycles \;

FROM ubuntu AS benchmark
COPY --from=benchmark-build /tmp/cycles /usr/local/bin/cycles
# The benchmark resolves the verifier relative to its compile-time manifest directory.
COPY --from=verifier /build/script/target/riscv64imac-unknown-none-elf/release/ckb-script /build/script/target/riscv64imac-unknown-none-elf/release/ckb-script
RUN mkdir -p /build/integration-tests
CMD ["cycles", "--ignored", "--nocapture"]

FROM scratch AS artifact
COPY --from=verifier /build/script/target/riscv64imac-unknown-none-elf/release/ckb-script /ckb-script
