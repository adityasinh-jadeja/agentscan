# =============================================================================
# Stage 1 – Builder
# =============================================================================
FROM python:3.11-slim AS builder

WORKDIR /build

# Install build-time system dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential && \
    rm -rf /var/lib/apt/lists/*

# Install the Python build tool
RUN pip install --no-cache-dir build

# Copy only the files needed for building the wheel
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/

# Build the wheel
RUN python -m build --wheel --outdir /build/dist

# =============================================================================
# Stage 2 – Runtime
# =============================================================================
FROM python:3.11-slim AS runtime

LABEL maintainer="AgentScan Contributors"
LABEL description="AgentScan – security scanner for LLM and MCP-based applications"

# Prevent Python from buffering stdout/stderr
ENV PYTHONUNBUFFERED=1
# Prevent Python from writing .pyc files
ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# Copy the built wheel from the builder stage
COPY --from=builder /build/dist/*.whl /tmp/

# Install the wheel and clean up
RUN pip install --no-cache-dir /tmp/*.whl && \
    rm -rf /tmp/*.whl

# Create a non-root user for security
RUN groupadd --gid 1000 agentscan && \
    useradd --uid 1000 --gid agentscan --shell /bin/bash --create-home agentscan

USER agentscan

ENTRYPOINT ["agentscan"]
