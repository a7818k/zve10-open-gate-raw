# Linux RE tools image, built for the host architecture (no emulation).
# See docs/CONTAINER_WORKFLOW.md. Build with containers/re-tools/run.sh --build, or:
#   docker build --build-context repo=/path/to/repo -t bionz-re-tools containers/re-tools
# The repo is a named build context, so only requirements.txt is copied; the repo is never sent whole.

# Ubuntu 24.04 LTS (noble); index digest as pulled 2026-12-01. Ships openjdk-25 for arm64 and amd64.
ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b
# Ghidra 12.2 PUBLIC, from github.com/NationalSecurityAgency/ghidra release Ghidra_12.2_build.
# sha256 checked against the zip itself (and the GitHub release asset digest) on 2026-12-01.
ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
ARG UNBLOB_VERSION=26.11.26
ARG BINWALK_VERSION=2.1.0

# ---- Stage 1: Ghidra distribution, native decompiler/sleigh for this arch -------------
FROM ${UBUNTU_IMAGE} AS ghidra
ARG GHIDRA_URL
ARG GHIDRA_SHA256

RUN test -n "${GHIDRA_SHA256}" || { echo "GHIDRA_SHA256 is empty; refusing to build an unverified Ghidra" >&2; exit 1; }

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl unzip build-essential bison flex zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/ghidra.zip "${GHIDRA_URL}" \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv /opt/ghidra_12.2_PUBLIC /opt/ghidra \
    && rm /tmp/ghidra.zip

# The release ships decompile/sleigh only for linux_x86_64. On arm64 they are built from the
# shipped C++ sources with the Makefile (the Gradle buildNatives route needs the full Gradle
# toolchain). The Makefile's own arch detection maps aarch64 to -m32, so ARCH_TYPE is overridden.
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
        amd64) os=linux_x86_64 ;; \
        arm64) os=linux_arm_64 ;; \
        *) echo "unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    dir=/opt/ghidra/Ghidra/Features/Decompiler/os/${os}; \
    if [ -x "${dir}/decompile" ] && [ -x "${dir}/sleigh" ]; then \
        echo "shipped natives present in ${dir}; not rebuilding"; \
    else \
        src=/opt/ghidra/Ghidra/Features/Decompiler/src/decompile/cpp; \
        make -C "${src}" -j"$(nproc)" ghidra_opt ARCH_TYPE=; \
        make -C "${src}" -j"$(nproc)" sleigh_opt ARCH_TYPE=; \
        mkdir -p "${dir}"; \
        cp "${src}/ghidra_opt" "${dir}/decompile"; \
        cp "${src}/sleigh_opt" "${dir}/sleigh"; \
        chmod 0755 "${dir}/decompile" "${dir}/sleigh"; \
    fi

# ---- Stage 2: runtime image --------------------------------------------------------------
FROM ${UBUNTU_IMAGE}
ARG UNBLOB_VERSION
ARG BINWALK_VERSION
ARG RE_UID=1000
ARG RE_GID=1000

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates git unzip python3 python3-venv python3-pip \
        openjdk-25-jdk-headless \
        gdb-multiarch binutils-multiarch llvm-18 \
        libmagic1 p7zip-full e2fsprogs squashfs-tools cpio lzop liblzo2-2 \
    && ln -s /usr/lib/llvm-18/bin/llvm-objdump /usr/local/bin/llvm-objdump \
    && ln -s "/usr/lib/jvm/java-25-openjdk-$(dpkg --print-architecture)" /opt/java-25 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghidra /opt/ghidra /opt/ghidra

# Pins: repo requirements.txt (named context "repo") plus the two standalone analysers.
COPY --from=repo requirements.txt /tmp/re-requirements.txt
RUN python3 -m venv /opt/re-venv \
    && /opt/re-venv/bin/pip install --no-cache-dir -r /tmp/re-requirements.txt \
        "unblob==${UNBLOB_VERSION}" "binwalk==${BINWALK_VERSION}" \
    && /opt/re-venv/bin/pip freeze > /opt/re-tools-pip-freeze.txt \
    && rm /tmp/re-requirements.txt

# Non-root user. Ubuntu's default UID 1000 account is removed so the mapped UID can be used.
RUN set -eux; \
    if getent passwd ubuntu >/dev/null; then userdel -r ubuntu; fi; \
    if getent group ubuntu >/dev/null; then groupdel ubuntu; fi; \
    groupadd --gid "${RE_GID}" re; \
    useradd --uid "${RE_UID}" --gid re --create-home --shell /bin/bash re; \
    git config --system --add safe.directory '*'

ENV PATH=/opt/re-venv/bin:$PATH \
    GHIDRA_HOME=/opt/ghidra \
    JAVA_HOME=/opt/java-25 \
    PYTHONDONTWRITEBYTECODE=1 \
    RE_OUT=/out

USER re
WORKDIR /work
CMD ["bash"]
