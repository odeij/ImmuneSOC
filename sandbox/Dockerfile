FROM ubuntu:22.04

# Prevent interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# Install system dependencies
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    python3-venv \
    nodejs \
    npm \
    chromium-browser \
    chromium-chromedriver \
    tcpdump \
    auditd \
    wget \
    curl \
    git \
    file \
    net-tools \
    iproute2 \
    procps \
    vim \
    && rm -rf /var/lib/apt/lists/*

# Install Python packages
RUN pip3 install --no-cache-dir \
    fastapi==0.109.0 \
    uvicorn==0.27.0 \
    playwright==1.41.0 \
    pydantic==2.5.0 \
    python-multipart==0.0.6 \
    aiofiles==23.2.1 \
    psutil==5.9.7

# Install Playwright browsers
RUN playwright install chromium

# Create app directory
WORKDIR /app

# Copy application files
COPY api/ /app/

# Create directories for artifacts and results
RUN mkdir -p /tmp/artifacts /tmp/results /tmp/captures

# Set permissions for tcpdump
RUN setcap cap_net_raw,cap_net_admin=eip /usr/bin/tcpdump

# Expose API port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Run the FastAPI server
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
