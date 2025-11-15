#!/bin/bash

# Build Docker-in-Docker sandbox image

echo "Building soc-sandbox:latest for Docker-in-Docker..."

docker build -f Dockerfile.dind -t soc-sandbox:latest .

if [ $? -eq 0 ]; then
    echo "✅ Build successful!"
    echo ""
    echo "Image: soc-sandbox:latest"
    echo ""
    echo "Test with:"
    echo "  docker run --rm soc-sandbox:latest python3 /app/executors/url_executor.py --url https://example.com --timeout 30"
    echo ""
else
    echo "❌ Build failed"
    exit 1
fi
