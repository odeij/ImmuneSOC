# Docker-in-Docker Sandbox - Complete Isolation

## Overview

The DinD (Docker-in-Docker) sandbox creates a **fresh, isolated container for EACH execution**, ensuring complete isolation and preventing contamination between analyses.

## Architecture

### Old Approach (Shared Container)
```
┌─────────────────────────────┐
│   soc-sandbox (persistent)  │
│                             │
│  Execution 1 → cleanup      │  ⚠️ Risk of contamination
│  Execution 2 → cleanup      │
│  Execution 3 → cleanup      │
└─────────────────────────────┘
```

### New Approach (Docker-in-Docker)
```
Execution 1:
┌──────────────────┐
│  Container #1    │
│  Execute → Kill  │  ✅ Complete isolation
└──────────────────┘

Execution 2:
┌──────────────────┐
│  Container #2    │
│  Execute → Kill  │  ✅ Fresh environment
└──────────────────┘

Execution 3:
┌──────────────────┐
│  Container #3    │
│  Execute → Kill  │  ✅ No contamination
└──────────────────┘
```

## Benefits

✅ **Complete Isolation**: Each execution gets a fresh container
✅ **No Contamination**: Impossible for malware to persist
✅ **Parallel Execution**: Can run multiple simultaneously
✅ **Auto-Cleanup**: Containers destroyed after execution
✅ **Resource Limits**: Per-execution memory/CPU limits
✅ **Network Isolation**: Each container has isolated network

## Build the Image

```bash
cd ~/soc-ai-agent/sandbox

# Make build script executable
chmod +x build-dind.sh

# Build the image
./build-dind.sh
```

This creates `soc-sandbox:latest` - the base image for disposable containers.

## Test Manually

### Test URL Execution
```bash
docker run --rm \
  soc-sandbox:latest \
  python3 /app/executors/url_executor.py \
  --url https://example.com \
  --timeout 30
```

### Test Script Execution
```bash
# Create test script
echo 'print("Hello from isolated container!")' | base64

# Run (replace BASE64_CONTENT with output above)
docker run --rm \
  soc-sandbox:latest \
  python3 /app/executors/script_executor.py \
  --content "cHJpbnQoIkhlbGxvIGZyb20gaXNvbGF0ZWQgY29udGFpbmVyISIpCg==" \
  --language python \
  --timeout 10
```

## Integration with n8n Node

The `SandboxClientDinD` class automatically:

1. **Creates** a new container from `soc-sandbox:latest`
2. **Executes** the artifact with security restrictions:
   - 512MB memory limit
   - 1 CPU limit
   - Max 100 processes
   - No new privileges
   - Network isolation
3. **Captures** results from stdout/stderr
4. **Destroys** the container (even if execution fails)

### Example Usage in TypeScript

```typescript
import { SandboxClientDinD } from './sandbox-client-dind';

const sandbox = new SandboxClientDinD();

// Ensure image exists
await sandbox.ensureImage();

// Execute URL in isolated container
const result = await sandbox.execute({
    type: 'url',
    content: 'https://suspicious-site.com',
    timeout: 60
});

console.log(result);
// {
//   execution_id: "exec_1234567890_abc",
//   status: "completed",
//   artifact_type: "url",
//   container_id: "f3a7b2c1d4e5",
//   results: { ... }
// }

// Container is automatically destroyed after execution
```

## Security Features

### Resource Limits
- **Memory**: 512MB hard limit
- **CPU**: 1 core
- **Processes**: Max 100
- **Disk**: Tmpfs (volatile, max 100MB)

### Isolation
- **Network**: Bridge mode (can make outbound, isolated from host)
- **Filesystem**: Read-only root with tmpfs for /tmp
- **Capabilities**: All dropped except NET_RAW (for network capture)
- **Privileges**: no-new-privileges security option

### Auto-Cleanup
- Containers set to `AutoRemove: true`
- Explicit cleanup in finally block
- Emergency cleanup function available

## Monitoring

### List Running Sandboxes
```bash
docker ps --filter "name=sandbox_"
```

### View Container Logs
```bash
# Get container ID from execution
docker logs <container_id>
```

### Monitor Resource Usage
```bash
docker stats $(docker ps --filter "name=sandbox_" -q)
```

## Emergency Cleanup

If containers are stuck:

```bash
# Stop all sandbox containers
docker ps --filter "name=sandbox_" -q | xargs -r docker stop

# Remove all sandbox containers
docker ps -a --filter "name=sandbox_" -q | xargs -r docker rm -f
```

Or use the API:
```typescript
const sandbox = new SandboxClientDinD();
await sandbox.cleanupAllSandboxes();
```

## Performance Considerations

### Container Creation Overhead
- **Time**: ~2-3 seconds per container
- **Acceptable for**: Security analysis (not real-time)
- **Optimization**: Pre-pull image, use SSD storage

### Parallel Execution
```typescript
// Run multiple analyses in parallel
const results = await Promise.all([
    sandbox.execute({ type: 'url', content: url1 }),
    sandbox.execute({ type: 'url', content: url2 }),
    sandbox.execute({ type: 'script', content: script1 }),
]);
```

### Resource Planning
- **Low Volume** (<10/min): 2GB RAM, 2 CPUs sufficient
- **Medium Volume** (10-100/min): 8GB RAM, 4 CPUs
- **High Volume** (>100/min): Consider Kubernetes Jobs

## Docker Socket Access

The n8n node needs access to Docker socket:

### If n8n runs on host:
```bash
# Socket available at: /var/run/docker.sock
# No additional configuration needed
```

### If n8n runs in Docker:
```yaml
# docker-compose.yml
services:
  n8n:
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    user: "root"  # Or add user to docker group
```

### If using Docker Desktop:
```typescript
// Use TCP connection
const sandbox = new SandboxClientDinD({
    host: 'host.docker.internal',
    port: 2375
});
```

## Troubleshooting

### "Image not found"
```bash
cd ~/soc-ai-agent/sandbox
./build-dind.sh
```

### "Cannot connect to Docker daemon"
```bash
# Check Docker is running
docker info

# Check socket permissions
ls -la /var/run/docker.sock

# Add user to docker group
sudo usermod -aG docker $USER
newgrp docker
```

### "Container creation failed"
- Check available resources: `docker system df`
- Clean up unused images: `docker system prune -a`
- Check Docker daemon logs: `journalctl -u docker`

### Containers not auto-removing
- Check Docker version (need 1.25+)
- Manually cleanup: `sandbox.cleanupAllSandboxes()`

## Comparison: Old vs New

| Feature | Shared Container | Docker-in-Docker |
|---------|-----------------|------------------|
| Isolation | ⚠️ Partial | ✅ Complete |
| Contamination Risk | ⚠️ High | ✅ None |
| Parallel Execution | ❌ No | ✅ Yes |
| Resource Limits | ⚠️ Global | ✅ Per-execution |
| Security | ⚠️ Medium | ✅ High |
| Performance | ✅ Fast | ⚠️ Slower (2-3s overhead) |
| Complexity | ✅ Simple | ⚠️ Moderate |

## Production Deployment

### Recommended Setup

1. **Pre-build and tag image**:
   ```bash
   docker build -f Dockerfile.dind -t myregistry.com/soc-sandbox:v1.0 .
   docker push myregistry.com/soc-sandbox:v1.0
   ```

2. **Use image in production**:
   ```typescript
   const sandbox = new SandboxClientDinD();
   sandbox.imageName = 'myregistry.com/soc-sandbox:v1.0';
   ```

3. **Monitor and alert**:
   - Track container creation failures
   - Monitor cleanup success rate
   - Alert on stuck containers

4. **Regular maintenance**:
   - Rebuild image monthly for security updates
   - Clean up orphaned containers
   - Monitor disk usage

## Next Steps

1. ✅ Build the image: `./build-dind.sh`
2. ✅ Test manually: Run example commands above
3. ✅ Update n8n node to use `SandboxClientDinD`
4. ✅ Test integration
5. ✅ Monitor and tune

---

**You now have TRUE sandbox isolation!** 🎉 Each execution is completely isolated with no risk of contamination.
