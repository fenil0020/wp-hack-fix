# WordPress Security Audit System - Docker Image
# SECURITY-HARDENED BUILD for handling potentially malicious files
# Using Alpine for faster builds and smaller image size

FROM python:3.12-alpine AS base

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Install system dependencies (Alpine uses apk, not apt)
RUN apk add --no-cache \
    curl \
    unzip \
    bash \
    && rm -rf /var/cache/apk/*

# Install Semgrep for static analysis
RUN pip install --no-cache-dir semgrep

# Create non-root user for running the application
RUN addgroup -S auditor && adduser -S -G auditor -h /app -s /sbin/nologin auditor

# Create app directory
WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY --chown=auditor:auditor . .

# Create directory structure with proper permissions
# QUARANTINE: client-sites is where potentially malicious files are extracted
# This directory stays INSIDE the container only
RUN mkdir -p \
    /app/uploads \
    /app/quarantine \
    /app/security-audit-reports \
    /app/backups \
    /app/drop-zone \
    /app/logs \
    && chown -R auditor:auditor /app

# client-sites is now symlinked to quarantine for isolation clarity
RUN ln -sf /app/quarantine /app/client-sites

# Make scripts executable
RUN chmod +x *.sh 2>/dev/null || true

# Expose the server port
EXPOSE 5000

# Switch to non-root user
USER auditor

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:5000/api/jobs || exit 1

# Default command - start the audit server
CMD ["python", "audit-server.py"]
