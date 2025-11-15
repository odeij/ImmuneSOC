/**
 * Parallel LLM Orchestrator
 * Runs GPT-4 Turbo and DeepSeek in parallel for dual-model analysis
 */

import OpenAI from 'openai';
import axios from 'axios';

export interface LLMAnalysis {
	classification: 'benign' | 'suspicious' | 'malicious';
	confidence: number; // 0-1
	severity: number; // 0-100
	reasoning: string;
	indicators: string[];
	recommendations: string[];
}

export interface ParallelAnalysisResult {
	gpt4: LLMAnalysis;
	deepseek: LLMAnalysis;
	consensus: boolean;
	confidence: 'low' | 'medium' | 'high';
	finalVerdict: 'benign' | 'suspicious' | 'malicious';
	reasoning: string;
	needsSandbox: boolean;
}

export interface AnalysisInput {
	logEntry: any;
	enrichedData: any;
	memory?: any;
	talosMatches?: any[];
}

export class ParallelLLMOrchestrator {
	private openai: OpenAI;
	private deepseekApiKey: string;
	private deepseekBaseUrl: string = 'https://api.deepseek.com/v1';

	constructor(openaiKey: string, deepseekKey: string) {
		this.openai = new OpenAI({ apiKey: openaiKey });
		this.deepseekApiKey = deepseekKey;
	}

	/**
	 * Run parallel analysis with both GPT-4 and DeepSeek
	 */
	async analyzeInParallel(input: AnalysisInput): Promise<ParallelAnalysisResult> {
		console.log('Starting parallel LLM analysis...');

		// Run both models in parallel
		const [gpt4Result, deepseekResult] = await Promise.all([
			this.analyzeWithGPT4(input),
			this.analyzeWithDeepSeek(input),
		]);

		// Compare and consolidate results
		const comparison = this.compareResults(gpt4Result, deepseekResult);

		console.log(`Analysis complete - GPT-4: ${gpt4Result.classification}, DeepSeek: ${deepseekResult.classification}, Consensus: ${comparison.consensus}`);

		return {
			gpt4: gpt4Result,
			deepseek: deepseekResult,
			...comparison,
		};
	}

	/**
	 * Analyze with GPT-4 Turbo
	 */
	private async analyzeWithGPT4(input: AnalysisInput): Promise<LLMAnalysis> {
		const prompt = this.buildAnalysisPrompt(input);

		try {
			const response = await this.openai.chat.completions.create({
				model: 'gpt-4-turbo-preview',
				messages: [
					{
						role: 'system',
						content: this.getSystemPrompt(),
					},
					{
						role: 'user',
						content: prompt,
					},
				],
				temperature: 0.3,
				response_format: { type: 'json_object' },
			});

			const content = response.choices[0].message.content;
			if (!content) {
				throw new Error('Empty response from GPT-4');
			}

			return JSON.parse(content) as LLMAnalysis;
		} catch (error) {
			console.error('GPT-4 analysis failed:', error);
			// Return default suspicious verdict on error
			return this.getDefaultAnalysis('error');
		}
	}

	/**
	 * Analyze with DeepSeek
	 */
	private async analyzeWithDeepSeek(input: AnalysisInput): Promise<LLMAnalysis> {
		const prompt = this.buildAnalysisPrompt(input);

		try {
			const response = await axios.post(
				`${this.deepseekBaseUrl}/chat/completions`,
				{
					model: 'deepseek-chat',
					messages: [
						{
							role: 'system',
							content: this.getSystemPrompt(),
						},
						{
							role: 'user',
							content: prompt,
						},
					],
					temperature: 0.3,
					response_format: { type: 'json_object' },
				},
				{
					headers: {
						'Content-Type': 'application/json',
						Authorization: `Bearer ${this.deepseekApiKey}`,
					},
				}
			);

			const content = response.data.choices[0].message.content;
			return JSON.parse(content) as LLMAnalysis;
		} catch (error) {
			console.error('DeepSeek analysis failed:', error);
			return this.getDefaultAnalysis('error');
		}
	}

	/**
	 * Build analysis prompt from input
	 */
	private buildAnalysisPrompt(input: AnalysisInput): string {
		let prompt = `Analyze the following security log entry for potential threats.\n\n`;

		// Add log entry
		prompt += `LOG ENTRY:\n${JSON.stringify(input.logEntry, null, 2)}\n\n`;

		// Add enriched data
		prompt += `ENRICHED THREAT INTELLIGENCE:\n`;
		prompt += `- AbuseIPDB Score: ${input.enrichedData.abuseipdb?.score || 0}\n`;
		prompt += `- VirusTotal Detections: ${input.enrichedData.virustotal?.detections || 0}\n`;
		prompt += `- IPQualityScore: ${input.enrichedData.ipqualityscore?.fraud_score || 0}\n\n`;

		// Add Talos matches if any
		if (input.talosMatches && input.talosMatches.length > 0) {
			prompt += `TALOS ZERO-DAY INTELLIGENCE:\n`;
			for (const match of input.talosMatches) {
				prompt += `- CVE: ${match.cve}\n`;
				prompt += `  Severity: ${match.severity}\n`;
				prompt += `  Exploited in Wild: ${match.exploited_in_wild}\n`;
				prompt += `  Description: ${match.description}\n\n`;
			}
		}

		// Add historical context from memory
		if (input.memory?.learned_patterns) {
			prompt += `HISTORICAL CONTEXT:\n`;
			prompt += `Similar patterns detected: ${input.memory.learned_patterns.attack_patterns?.length || 0}\n`;
			prompt += `Known false positive patterns: ${input.memory.false_positives?.length || 0}\n\n`;
		}

		prompt += `TASK:\n`;
		prompt += `Analyze this log entry and determine if it represents a security threat.\n`;
		prompt += `Consider:\n`;
		prompt += `1. The enriched threat intelligence data\n`;
		prompt += `2. Any Talos zero-day matches (CRITICAL if present)\n`;
		prompt += `3. Historical patterns from past incidents\n`;
		prompt += `4. Behavioral anomalies\n\n`;

		prompt += `Respond with a JSON object containing:\n`;
		prompt += `{\n`;
		prompt += `  "classification": "benign" | "suspicious" | "malicious",\n`;
		prompt += `  "confidence": 0.0-1.0,\n`;
		prompt += `  "severity": 0-100,\n`;
		prompt += `  "reasoning": "detailed explanation",\n`;
		prompt += `  "indicators": ["list", "of", "suspicious", "indicators"],\n`;
		prompt += `  "recommendations": ["recommended", "actions"]\n`;
		prompt += `}\n`;

		return prompt;
	}

	/**
	 * Get system prompt for security analysis
	 */
	private getSystemPrompt(): string {
		return `You are an expert cybersecurity analyst specializing in threat detection and incident response.
Your role is to analyze security logs and identify potential threats including:
- Malware infections and C2 communications
- Exploitation attempts and zero-day attacks
- Insider threats and data exfiltration
- Brute force attacks and credential stuffing
- Lateral movement and privilege escalation
- Phishing and social engineering

You have access to:
- Enriched threat intelligence from multiple sources
- Talos zero-day vulnerability reports
- Historical attack patterns and false positives

Provide objective, evidence-based analysis with clear reasoning.
Always respond with valid JSON format.`;
	}

	/**
	 * Compare results from both models
	 */
	private compareResults(
		gpt4: LLMAnalysis,
		deepseek: LLMAnalysis
	): {
		consensus: boolean;
		confidence: 'low' | 'medium' | 'high';
		finalVerdict: 'benign' | 'suspicious' | 'malicious';
		reasoning: string;
		needsSandbox: boolean;
	} {
		// Check classification agreement
		const agreeOnClass = gpt4.classification === deepseek.classification;

		// Check severity agreement (within 20 points)
		const severityDiff = Math.abs(gpt4.severity - deepseek.severity);
		const agreeOnSeverity = severityDiff < 20;

		// Determine overall consensus
		const consensus = agreeOnClass && agreeOnSeverity;

		// Calculate confidence
		let confidence: 'low' | 'medium' | 'high';
		if (consensus && gpt4.confidence > 0.7 && deepseek.confidence > 0.7) {
			confidence = 'high';
		} else if (consensus) {
			confidence = 'medium';
		} else {
			confidence = 'low';
		}

		// Determine final verdict
		let finalVerdict: 'benign' | 'suspicious' | 'malicious';
		let reasoning: string;

		if (agreeOnClass) {
			// Both agree on classification
			finalVerdict = gpt4.classification;
			reasoning = `Both models agree: ${finalVerdict}. ${gpt4.reasoning}`;
		} else {
			// Models disagree - use conservative approach
			if (gpt4.classification === 'malicious' || deepseek.classification === 'malicious') {
				finalVerdict = 'suspicious'; // Escalate to suspicious when one says malicious
				reasoning = `Models disagree (GPT-4: ${gpt4.classification}, DeepSeek: ${deepseek.classification}). Marking as suspicious for further investigation.`;
			} else if (gpt4.classification === 'suspicious' || deepseek.classification === 'suspicious') {
				finalVerdict = 'suspicious';
				reasoning = `Models disagree (GPT-4: ${gpt4.classification}, DeepSeek: ${deepseek.classification}). One model flagged as suspicious.`;
			} else {
				finalVerdict = 'benign';
				reasoning = `Both models indicate benign activity.`;
			}
		}

		// Determine if sandbox is needed
		const needsSandbox = this.decideSandboxExecution(finalVerdict, consensus, gpt4, deepseek);

		return {
			consensus,
			confidence,
			finalVerdict,
			reasoning,
			needsSandbox,
		};
	}

	/**
	 * Decide if sandbox execution is needed
	 */
	private decideSandboxExecution(
		verdict: string,
		consensus: boolean,
		gpt4: LLMAnalysis,
		deepseek: LLMAnalysis
	): boolean {
		// Always sandbox if both agree it's malicious
		if (verdict === 'malicious' && consensus) {
			return true;
		}

		// Sandbox if models disagree (need evidence)
		if (!consensus) {
			return true;
		}

		// Sandbox if suspicious with high severity
		if (verdict === 'suspicious' && (gpt4.severity > 70 || deepseek.severity > 70)) {
			return true;
		}

		// Skip sandbox for low severity or benign
		return false;
	}

	/**
	 * Get default analysis for error cases
	 */
	private getDefaultAnalysis(reason: string): LLMAnalysis {
		return {
			classification: 'suspicious',
			confidence: 0.5,
			severity: 50,
			reasoning: `Analysis failed: ${reason}. Marking as suspicious for manual review.`,
			indicators: ['analysis_error'],
			recommendations: ['manual_review_required'],
		};
	}
}
