# syntax=docker/dockerfile:1
# One image definition for the x86_64 host route (see README.md):
#   linux/amd64  supervisor, WebUI and host-neutral stages; no host compiler
#   linux/arm64  stages that execute AArch64 code, run under QEMU via binfmt
# The repository is bind-mounted at run time, never copied into the image.
ARG UBUNTU=ubuntu:26.04
ARG DOCKER_CLI=docker:cli

FROM ${DOCKER_CLI} AS docker-cli

FROM ${UBUNTU}
ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1

# Compilers exist only on arm64: every stage that compiles is routed there.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl git openssh-client tini \
      python3 python3-capstone python3-pyelftools python3-unicorn python3-ijson \
      binutils-aarch64-linux-gnu binutils-arm-linux-gnueabihf \
 && if [ "$TARGETARCH" = arm64 ]; then \
      apt-get install -y --no-install-recommends binutils gcc g++ libc6-dev \
        gcc-aarch64-linux-gnu g++-aarch64-linux-gnu; \
    fi \
 && rm -rf /var/lib/apt/lists/*

# A misrouted stage must fail on amd64 instead of silently building x86 objects
# with a bare `gcc`, so the amd64 image may not carry a host toolchain.
RUN if [ "$TARGETARCH" = amd64 ]; then \
      for tool in gcc cc g++ c++ as ld ar nm; do \
        if command -v "$tool" >/dev/null; then echo "host $tool must not exist" >&2; exit 1; fi; \
      done; \
    fi

# Emission assembles on amd64 and qualification on arm64, so both images must
# carry the same assembler and Python stack. stage-entry compares the two.
RUN mkdir -p /opt/armport && { python3 -c 'import platform; print("python", platform.python_version())'; \
      dpkg-query -W -f='${Package} ${Version}\n' \
        python3-capstone python3-pyelftools python3-unicorn python3-ijson \
        binutils-aarch64-linux-gnu binutils-arm-linux-gnueabihf; \
    } > /opt/armport/toolchain

COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY stage-entry /opt/armport/stage-entry
