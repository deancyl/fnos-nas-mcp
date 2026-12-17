FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

ARG BLENDER_VERSION=4.2.4
ARG BLENDER_MAJOR=4.2

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    BLENDER_BIN=/usr/local/bin/blender

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    xz-utils \
    xvfb \
    ffmpeg \
    libgl1 \
    libglu1-mesa \
    libegl1 \
    libopengl0 \
    libxi6 \
    libxrender1 \
    libxkbcommon0 \
    libsm6 \
    libice6 \
    libxxf86vm1 \
    libxfixes3 \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "https://download.blender.org/release/Blender${BLENDER_MAJOR}/blender-${BLENDER_VERSION}-linux-x64.tar.xz" -o /tmp/blender.tar.xz \
    && mkdir -p /opt/blender \
    && tar -xJf /tmp/blender.tar.xz -C /opt/blender --strip-components=1 \
    && ln -sf /opt/blender/blender /usr/local/bin/blender \
    && rm -f /tmp/blender.tar.xz

WORKDIR /app
RUN uv pip install --system --no-cache starlette uvicorn

COPY worker.py /app/worker.py

RUN useradd -u 1000 -g 100 -m -s /bin/sh mcpuser || true \
    && chown -R 1000:1001 /app

USER 1000:1001

EXPOSE 8090
CMD ["uvicorn", "worker:app", "--host", "0.0.0.0", "--port", "8090"]
