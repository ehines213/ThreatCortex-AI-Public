FROM ghcr.io/ggml-org/llama.cpp@sha256:6d5152a83933fc808dc5e89f34839ad3fb3da41372d764382dafd2cb2e23565f
# Only reviewed local debs. Preserve upstream CUDA environment and entrypoint.
RUN --network=none --mount=type=bind,target=/stage set -eu; cd /stage; \
    sha256sum -c noble.sha256; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get -y --no-remove --no-install-recommends install $(awk '{print "/stage/" $2}' noble.sha256); \
    apt-get check; dpkg --audit > /tmp/dpkg-audit; \
    test ! -s /tmp/dpkg-audit; test -x /app/llama-server; command -v curl
USER 1000:1000
