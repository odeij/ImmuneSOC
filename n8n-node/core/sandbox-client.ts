/**
 * Sandbox Client
 * Communicate with Docker sandbox container for artifact execution
 */

import axios from 'axios';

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
}

export class SandboxClient {
	private baseUrl: string;
	private timeout: number;

	constructor(baseUrl: string = 'http://localhost:8000', timeout: number = 300000) {
		this.baseUrl = baseUrl;
		this.timeout = timeout;
	}

	/**
	 * Execute artifact in sandbox
	 */
	async execute(request: SandboxRequest): Promise<SandboxResult> {
		console.log(`Executing ${request.type} in sandbox...`);

		try {
			const response = await axios.post(
				`${this.baseUrl}/execute`,
				{
					type: request.type,
					content: request.content,
					timeout: request.timeout || 300,
					metadata: request.metadata || {},
				},
				{
					timeout: this.timeout,
					headers: {
						'Content-Type': 'application/json',
					},
				}
			);

			console.log(`Sandbox execution completed: ${response.data.status}`);
			return response.data;
		} catch (error: any) {
			console.error(`Sandbox execution failed: ${error.message}`);

			return {
				execution_id: 'error',
				status: 'error',
				artifact_type: request.type,
				error: error.message,
			};
		}
	}

	/**
	 * Execute artifact asynchronously
	 */
	async executeAsync(request: SandboxRequest): Promise<{ execution_id: string }> {
		try {
			const response = await axios.post(`${this.baseUrl}/execute/async`, {
				type: request.type,
				content: request.content,
				timeout: request.timeout || 300,
				metadata: request.metadata || {},
			});

			return response.data;
		} catch (error: any) {
			throw new Error(`Failed to start async execution: ${error.message}`);
		}
	}

	/**
	 * Get execution status and results
	 */
	async getExecutionStatus(executionId: string): Promise<SandboxResult> {
		try {
			const response = await axios.get(`${this.baseUrl}/execution/${executionId}`);
			return response.data;
		} catch (error: any) {
			throw new Error(`Failed to get execution status: ${error.message}`);
		}
	}

	/**
	 * Health check
	 */
	async healthCheck(): Promise<boolean> {
		try {
			const response = await axios.get(`${this.baseUrl}/health`, { timeout: 5000 });
			return response.data.status === 'healthy';
		} catch (error) {
			console.error('Sandbox health check failed:', error);
			return false;
		}
	}

	/**
	 * Cleanup sandbox
	 */
	async cleanup(): Promise<void> {
		try {
			await axios.delete(`${this.baseUrl}/cleanup`);
			console.log('Sandbox cleaned up successfully');
		} catch (error) {
			console.error('Sandbox cleanup failed:', error);
		}
	}

	/**
	 * Determine artifact type from log entry
	 */
	determineArtifactType(logEntry: any): 'url' | 'file' | 'script' | null {
		const logString = JSON.stringify(logEntry).toLowerCase();

		// Check for URL patterns
		if (logString.includes('http://') || logString.includes('https://')) {
			return 'url';
		}

		// Check for script patterns
		if (
			logString.includes('powershell') ||
			logString.includes('cmd.exe') ||
			logString.includes('bash') ||
			logString.includes('python') ||
			logString.includes('node')
		) {
			return 'script';
		}

		// Check for file patterns
		if (logString.includes('.exe') || logString.includes('.dll') || logString.includes('.bin')) {
			return 'file';
		}

		return null;
	}

	/**
	 * Extract artifact content from log entry
	 */
	extractArtifact(logEntry: any, type: 'url' | 'file' | 'script'): string | null {
		const logString = JSON.stringify(logEntry);

		if (type === 'url') {
			const urlMatch = logString.match(/https?:\/\/[^\s<>"{}|\\^`[\]]+/);
			return urlMatch ? urlMatch[0] : null;
		}

		if (type === 'script') {
			// Try to extract script content
			// Look for common script indicators
			if (logEntry.command) {
				return logEntry.command;
			}
			if (logEntry.script) {
				return logEntry.script;
			}
			if (logEntry.powershell) {
				return logEntry.powershell;
			}
		}

		if (type === 'file') {
			// Try to extract file content (if base64 encoded)
			if (logEntry.file_content) {
				return logEntry.file_content;
			}
			if (logEntry.base64) {
				return logEntry.base64;
			}
		}

		return null;
	}

	/**
	 * Analyze sandbox results and determine if malicious
	 */
	analyzeSandboxResults(sandboxResult: SandboxResult): {
		verdict: 'benign' | 'suspicious' | 'malicious';
		indicators: string[];
		confidence: number;
	} {
		if (sandboxResult.status === 'error') {
			return {
				verdict: 'suspicious',
				indicators: ['sandbox_execution_error'],
				confidence: 0.5,
			};
		}

		const results = sandboxResult.results;
		const indicators: string[] = [];
		let suspicionScore = 0;

		// Check verdict if available
		if (results?.verdict) {
			if (results.verdict === 'malicious') {
				suspicionScore += 80;
				indicators.push('sandbox_verdict_malicious');
			} else if (results.verdict === 'suspicious') {
				suspicionScore += 50;
				indicators.push('sandbox_verdict_suspicious');
			}
		}

		// Check network connections
		if (results?.network_connections && results.network_connections.length > 0) {
			suspicionScore += 30;
			indicators.push(`network_connections: ${results.network_connections.length}`);
		}

		// Check suspicious indicators
		if (results?.suspicious_indicators) {
			for (const ind of results.suspicious_indicators) {
				indicators.push(ind.type);
				if (ind.severity === 'high') {
					suspicionScore += 25;
				} else if (ind.severity === 'medium') {
					suspicionScore += 15;
				}
			}
		}

		// Check for process creation
		if (results?.processes && results.processes.length > 0) {
			suspicionScore += 20;
			indicators.push(`spawned_processes: ${results.processes.length}`);
		}

		// Determine verdict
		let verdict: 'benign' | 'suspicious' | 'malicious';
		if (suspicionScore >= 70) {
			verdict = 'malicious';
		} else if (suspicionScore >= 35) {
			verdict = 'suspicious';
		} else {
			verdict = 'benign';
		}

		return {
			verdict,
			indicators,
			confidence: Math.min(suspicionScore / 100, 1.0),
		};
	}
}
