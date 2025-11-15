/**
 * Sandbox Client - Docker-in-Docker
 * Creates isolated containers for each execution
 */

import Docker from 'dockerode';
import * as stream from 'stream';

export interface SandboxRequest {
	type: 'url' | 'file' | 'script';
	content: string;
	timeout?: number;
	metadata?: any;
}

export interface SandboxResult {
	execution_id: string;
	status: string;
	artifact_type: string;
	results?: any;
	error?: string;
	container_id?: string;
}

export class SandboxClientDinD {
	private docker: Docker;
	private imageName: string = 'soc-sandbox:latest';
	private defaultTimeout: number = 300; // 5 minutes

	constructor(dockerOptions?: Docker.DockerOptions) {
		// Connect to Docker daemon
		// If running in Docker, use unix socket
		// If running locally, can use default socket
		this.docker = new Docker(dockerOptions || { socketPath: '/var/run/docker.sock' });
	}

	/**
	 * Execute artifact in isolated container
	 */
	async execute(request: SandboxRequest): Promise<SandboxResult> {
		const executionId = `exec_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
		const timeout = (request.timeout || this.defaultTimeout) * 1000; // Convert to ms

		console.log(`[${executionId}] Creating isolated container for ${request.type} execution`);

		let container: Docker.Container | null = null;

		try {
			// Create container with proper isolation
			container = await this.createIsolatedContainer(executionId, request);

			// Start container
			await container.start();
			console.log(`[${executionId}] Container started: ${container.id.substring(0, 12)}`);

			// Wait for execution to complete with timeout
			const result = await this.waitForCompletion(container, timeout);

			// Get logs and parse results
			const logs = await this.getContainerLogs(container);
			const parsedResults = this.parseExecutionResults(logs, request.type);

			console.log(`[${executionId}] Execution completed: ${result.StatusCode === 0 ? 'success' : 'failed'}`);

			return {
				execution_id: executionId,
				status: result.StatusCode === 0 ? 'completed' : 'failed',
				artifact_type: request.type,
				container_id: container.id.substring(0, 12),
				results: parsedResults,
			};
		} catch (error: any) {
			console.error(`[${executionId}] Execution failed:`, error.message);

			return {
				execution_id: executionId,
				status: 'error',
				artifact_type: request.type,
				container_id: container?.id.substring(0, 12),
				error: error.message,
			};
		} finally {
			// Always clean up - remove container
			if (container) {
				await this.cleanupContainer(container, executionId);
			}
		}
	}

	/**
	 * Create isolated container with security restrictions
	 */
	private async createIsolatedContainer(
		executionId: string,
		request: SandboxRequest
	): Promise<Docker.Container> {
		// Build command based on artifact type
		const cmd = this.buildExecutionCommand(request);

		// Create container with strict isolation
		const container = await this.docker.createContainer({
			Image: this.imageName,
			name: `sandbox_${executionId}`,
			Cmd: cmd,
			Env: [
				`EXECUTION_ID=${executionId}`,
				`ARTIFACT_TYPE=${request.type}`,
				`TIMEOUT=${request.timeout || this.defaultTimeout}`,
			],
			AttachStdout: true,
			AttachStderr: true,
			Tty: false,
			NetworkingConfig: {
				EndpointsConfig: {
					isolated: {
						IPAMConfig: {},
						Links: [],
						Aliases: [],
					},
				},
			},
			HostConfig: {
				// Resource limits
				Memory: 512 * 1024 * 1024, // 512MB
				MemorySwap: 512 * 1024 * 1024, // No swap
				NanoCpus: 1000000000, // 1 CPU
				PidsLimit: 100, // Max 100 processes

				// Network isolation (can make outbound but isolated from host)
				NetworkMode: 'bridge',
				Dns: ['8.8.8.8', '1.1.1.1'],

				// Security options
				ReadonlyRootfs: false, // Need write access for execution
				SecurityOpt: ['no-new-privileges'],
				CapDrop: ['ALL'],
				CapAdd: ['NET_RAW'], // For tcpdump

				// Auto-remove on exit
				AutoRemove: true,

				// Tmpfs for volatile storage
				Tmpfs: {
					'/tmp': 'rw,noexec,nosuid,size=100m',
				},
			},
		});

		return container;
	}

	/**
	 * Build execution command based on artifact type
	 */
	private buildExecutionCommand(request: SandboxRequest): string[] {
		// Encode content to base64 for safe passing
		const contentB64 = Buffer.from(request.content).toString('base64');

		switch (request.type) {
			case 'url':
				return [
					'python3',
					'/app/executors/url_executor.py',
					'--url',
					request.content,
					'--timeout',
					String(request.timeout || this.defaultTimeout),
				];

			case 'file':
				return [
					'python3',
					'/app/executors/file_executor.py',
					'--content',
					contentB64,
					'--filename',
					request.metadata?.filename || 'artifact',
				];

			case 'script':
				return [
					'python3',
					'/app/executors/script_executor.py',
					'--content',
					contentB64,
					'--language',
					request.metadata?.language || 'auto',
				];

			default:
				throw new Error(`Unsupported artifact type: ${request.type}`);
		}
	}

	/**
	 * Wait for container to complete execution
	 */
	private async waitForCompletion(
		container: Docker.Container,
		timeout: number
	): Promise<{ StatusCode: number }> {
		return new Promise((resolve, reject) => {
			const timeoutHandle = setTimeout(() => {
				reject(new Error(`Execution timed out after ${timeout}ms`));
			}, timeout);

			container.wait((err, data) => {
				clearTimeout(timeoutHandle);
				if (err) {
					reject(err);
				} else {
					resolve(data as { StatusCode: number });
				}
			});
		});
	}

	/**
	 * Get container logs
	 */
	private async getContainerLogs(container: Docker.Container): Promise<string> {
		const logStream = await container.logs({
			stdout: true,
			stderr: true,
			follow: false,
		});

		return new Promise((resolve, reject) => {
			const chunks: Buffer[] = [];

			logStream.on('data', (chunk: Buffer) => {
				chunks.push(chunk);
			});

			logStream.on('end', () => {
				// Docker log format includes 8-byte header, strip it
				const fullLog = Buffer.concat(chunks);
				const logText = this.stripDockerLogHeaders(fullLog);
				resolve(logText);
			});

			logStream.on('error', reject);
		});
	}

	/**
	 * Strip Docker log headers (8 bytes per line)
	 */
	private stripDockerLogHeaders(buffer: Buffer): string {
		const lines: string[] = [];
		let offset = 0;

		while (offset < buffer.length) {
			// Docker log format: [8 bytes header][message]
			const header = buffer.slice(offset, offset + 8);
			offset += 8;

			if (header.length < 8) break;

			// Size is in bytes 4-7 (big endian)
			const size = header.readUInt32BE(4);

			if (offset + size > buffer.length) break;

			const message = buffer.slice(offset, offset + size).toString('utf-8');
			lines.push(message);

			offset += size;
		}

		return lines.join('');
	}

	/**
	 * Parse execution results from logs
	 */
	private parseExecutionResults(logs: string, artifactType: string): any {
		try {
			// Look for JSON result marker
			const jsonMatch = logs.match(/\[RESULT\](.*?)\[\/RESULT\]/s);

			if (jsonMatch) {
				return JSON.parse(jsonMatch[1]);
			}

			// Fallback: return raw logs
			return {
				raw_output: logs,
				parsed: false,
				artifact_type: artifactType,
			};
		} catch (error) {
			console.error('Failed to parse execution results:', error);
			return {
				raw_output: logs,
				parsed: false,
				error: 'Failed to parse results',
			};
		}
	}

	/**
	 * Cleanup container
	 */
	private async cleanupContainer(container: Docker.Container, executionId: string): Promise<void> {
		try {
			// Stop container if still running
			const info = await container.inspect();
			if (info.State.Running) {
				console.log(`[${executionId}] Stopping container`);
				await container.stop({ t: 5 }); // 5 second grace period
			}

			// Remove container (if AutoRemove didn't work)
			try {
				await container.remove({ force: true });
				console.log(`[${executionId}] Container removed`);
			} catch (err: any) {
				if (!err.message.includes('No such container')) {
					console.error(`[${executionId}] Failed to remove container:`, err.message);
				}
				// Container was auto-removed
			}
		} catch (error: any) {
			console.error(`[${executionId}] Cleanup error:`, error.message);
		}
	}

	/**
	 * Check if sandbox image exists, build if not
	 */
	async ensureImage(): Promise<void> {
		try {
			await this.docker.getImage(this.imageName).inspect();
			console.log(`Image ${this.imageName} exists`);
		} catch (error: any) {
			if (error.statusCode === 404) {
				console.log(`Image ${this.imageName} not found, please build it first`);
				throw new Error(
					`Sandbox image ${this.imageName} not found. Run: cd sandbox && docker build -t ${this.imageName} .`
				);
			}
			throw error;
		}
	}

	/**
	 * Health check - verify Docker connection and image
	 */
	async healthCheck(): Promise<boolean> {
		try {
			// Check Docker connection
			await this.docker.ping();

			// Check if image exists
			await this.ensureImage();

			return true;
		} catch (error) {
			console.error('Sandbox health check failed:', error);
			return false;
		}
	}

	/**
	 * Get Docker info
	 */
	async getDockerInfo(): Promise<any> {
		return await this.docker.info();
	}

	/**
	 * List running sandbox containers
	 */
	async listRunningSandboxes(): Promise<Docker.ContainerInfo[]> {
		const containers = await this.docker.listContainers({
			filters: {
				name: ['sandbox_'],
			},
		});
		return containers;
	}

	/**
	 * Cleanup all sandbox containers (emergency cleanup)
	 */
	async cleanupAllSandboxes(): Promise<number> {
		const containers = await this.listRunningSandboxes();
		let cleaned = 0;

		for (const containerInfo of containers) {
			try {
				const container = this.docker.getContainer(containerInfo.Id);
				await container.stop({ t: 5 });
				await container.remove({ force: true });
				cleaned++;
			} catch (error) {
				console.error(`Failed to cleanup container ${containerInfo.Id}:`, error);
			}
		}

		console.log(`Cleaned up ${cleaned} sandbox containers`);
		return cleaned;
	}
}
