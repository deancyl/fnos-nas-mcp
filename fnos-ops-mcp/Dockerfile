FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    iputils-ping \
    dnsutils \
    curl \
    git \
    ripgrep \
    nodejs \
    npm \
    ffmpeg \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN uv pip install --system --no-cache -r requirements.txt

COPY server.py .

RUN useradd -u 1000 -g 100 -m -s /bin/sh mcpuser || true
USER 1000:1001

EXPOSE 8000
CMD ["python", "server.py"]
