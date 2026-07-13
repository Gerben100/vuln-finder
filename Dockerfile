FROM docker.io/altlinux/devel:sisyphus

# The base image has /bin, /lib as directories. Sisyphus packages require usr-merge.
# We install the tool and run the migration before installing the rest of the packages.
# We update filesystem in the RPM database without running scripts (hier-convert doesn't work on union FS).
# After this, packages depending on filesystem >= 3.1 won't try to upgrade it.
RUN apt-get update \
    && apt-get install -y usrmerge-hier-convert \
    && apt-get -d install -y filesystem \
    && rpm -U --noscripts /var/cache/apt/archives/filesystem*.rpm 2>/dev/null || true \
    && apt-get clean && rm -rf /var/lib/apt/lists && mkdir -p /var/lib/apt/lists/partial \
    && mkdir -p /var/cache/apt/archives/partial

RUN apt-get update && apt-get install -y \
    \
    # Basic build tools
    curl wget git \
    gcc gcc-c++ make binutils \
    clang \
    pkgconfig autoconf automake libtool cmake ninja-build \
    python3 \
    libssl-devel zlib-devel \
    jq \
    \
    # ASAN / UBSAN runtime
    libasan8 \
    libubsan1 \
    \
    # Fuzzers (libFuzzer — part of clang, -fsanitize=fuzzer)
    afl++ \
    honggfuzz \
    \
    # Debugging
    gdb \
    lldb \
    strace \
    ltrace \
    valgrind \
    \
    # Static analysis and utilities
    cppcheck \
    bear \
    patchelf \
    checksec \
    \
    # Node.js + npm
    node npm \
    \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists && mkdir -p /var/lib/apt/lists/partial \
    && mkdir -p /var/cache/apt/archives/partial

# Claude Code CLI
RUN npm install -g @anthropic-ai/claude-code

# Application structure
RUN mkdir -p /app/findings /app/logs /app/workspace

# Non-root user for running Claude (--dangerously-skip-permissions is forbidden as root)
RUN useradd -m -u 1000 fuzzer && chown -R fuzzer:fuzzer /app

WORKDIR /app

COPY instance.py /app/instance.py
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# Entrypoint starts as root (for apt-get), then switches to fuzzer
ENTRYPOINT ["/app/entrypoint.sh"]
