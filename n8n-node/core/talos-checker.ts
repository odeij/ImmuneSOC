/**
 * Talos Zero-Day Checker
 * Check logs against Talos zero-day intelligence for gap detection
 */

import { Memory } from './memory';

export interface TalosMatch {
	cve: string;
	title: string;
	severity: string;
	exploited_in_wild: boolean;
	url: string;
	description: string;
	match_reason: string;
	confidence: number;
}

export class TalosChecker {
	/**
	 * Check log entry against Talos zero-day intelligence
	 */
	checkForZeroDays(logEntry: any, enrichedData: any, memory: Memory): TalosMatch[] {
		const matches: TalosMatch[] = [];
		const zeroDays = memory.talos_intelligence.zero_days;

		if (!zeroDays || zeroDays.length === 0) {
			return matches;
		}

		console.log(`Checking against ${zeroDays.length} Talos zero-days`);

		// Extract indicators from log entry
		const logIndicators = this.extractIndicatorsFromLog(logEntry);

		// Check each zero-day
		for (const zeroDay of zeroDays) {
			const match = this.matchZeroDay(zeroDay, logIndicators, enrichedData);
			if (match) {
				matches.push(match);
			}
		}

		if (matches.length > 0) {
			console.log(`Found ${matches.length} Talos zero-day match(es)`);
		}

		return matches;
	}

	/**
	 * Extract indicators from log entry
	 */
	private extractIndicatorsFromLog(logEntry: any): {
		ips: string[];
		domains: string[];
		urls: string[];
		patterns: string[];
	} {
		const indicators = {
			ips: [] as string[],
			domains: [] as string[],
			urls: [] as string[],
			patterns: [] as string[],
		};

		const logString = JSON.stringify(logEntry).toLowerCase();

		// Extract IPs
		const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
		const ipMatches = logString.match(ipRegex);
		if (ipMatches) {
			indicators.ips = Array.from(new Set(ipMatches));
		}

		// Extract domains
		const domainRegex = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/g;
		const domainMatches = logString.match(domainRegex);
		if (domainMatches) {
			indicators.domains = Array.from(new Set(domainMatches));
		}

		// Extract URLs
		const urlRegex = /https?:\/\/[^\s<>"{}|\\^`[\]]+/g;
		const urlMatches = logString.match(urlRegex);
		if (urlMatches) {
			indicators.urls = Array.from(new Set(urlMatches));
		}

		// Extract patterns (keywords, commands, etc.)
		indicators.patterns = this.extractPatterns(logEntry);

		return indicators;
	}

	/**
	 * Extract behavioral patterns from log
	 */
	private extractPatterns(logEntry: any): string[] {
		const patterns: string[] = [];
		const logString = JSON.stringify(logEntry).toLowerCase();

		// Common attack patterns
		const attackPatterns = [
			'powershell',
			'cmd.exe',
			'base64',
			'encoded',
			'exec',
			'eval',
			'wget',
			'curl',
			'download',
			'reverse shell',
			'mimikatz',
			'kerberos',
			'ntlm',
			'smb',
			'wmi',
			'registry',
			'scheduled task',
			'persistence',
		];

		for (const pattern of attackPatterns) {
			if (logString.includes(pattern)) {
				patterns.push(pattern);
			}
		}

		return patterns;
	}

	/**
	 * Match a zero-day against log indicators
	 */
	private matchZeroDay(
		zeroDay: any,
		logIndicators: any,
		enrichedData: any
	): TalosMatch | null {
		const matchReasons: string[] = [];
		let confidence = 0;

		// Check IP matches
		if (zeroDay.iocs?.ips && zeroDay.iocs.ips.length > 0) {
			const ipMatches = logIndicators.ips.filter((ip: string) =>
				zeroDay.iocs.ips.includes(ip)
			);
			if (ipMatches.length > 0) {
				matchReasons.push(`IP match: ${ipMatches.join(', ')}`);
				confidence += 40;
			}
		}

		// Check domain matches
		if (zeroDay.iocs?.domains && zeroDay.iocs.domains.length > 0) {
			const domainMatches = logIndicators.domains.filter((domain: string) =>
				zeroDay.iocs.domains.some((zdDomain: string) => domain.includes(zdDomain))
			);
			if (domainMatches.length > 0) {
				matchReasons.push(`Domain match: ${domainMatches.join(', ')}`);
				confidence += 35;
			}
		}

		// Check file hash matches
		if (zeroDay.iocs?.file_hashes && zeroDay.iocs.file_hashes.length > 0) {
			// Check if log contains any file hashes
			const logString = JSON.stringify(logIndicators).toLowerCase();
			const hashMatches = zeroDay.iocs.file_hashes.filter((hash: string) =>
				logString.includes(hash.toLowerCase())
			);
			if (hashMatches.length > 0) {
				matchReasons.push(`File hash match: ${hashMatches.length} hash(es)`);
				confidence += 50; // High confidence for hash match
			}
		}

		// Check TTP matches (behavioral patterns)
		if (zeroDay.ttps && zeroDay.ttps.length > 0) {
			const ttpMatches = logIndicators.patterns.filter((pattern: string) => {
				// Check if pattern relates to any TTP
				const relatedTTPs = zeroDay.ttps.filter((ttp: string) =>
					this.isTTPRelatedToPattern(ttp, pattern)
				);
				return relatedTTPs.length > 0;
			});

			if (ttpMatches.length > 0) {
				matchReasons.push(`Behavioral pattern match: ${ttpMatches.join(', ')}`);
				confidence += 25;
			}
		}

		// Check if enriched data is clean (gap detection scenario)
		const enrichedIsClean = this.isEnrichedDataClean(enrichedData);
		if (enrichedIsClean && matchReasons.length > 0) {
			// This is a zero-day gap detection scenario
			matchReasons.push('Gap detected: Enriched data clean but Talos indicators match');
			confidence += 15;
		}

		// Return match if we have sufficient confidence
		if (confidence >= 25) {
			// Minimum threshold
			return {
				cve: zeroDay.cve,
				title: zeroDay.title,
				severity: zeroDay.severity,
				exploited_in_wild: zeroDay.exploited_in_wild,
				url: zeroDay.url,
				description: zeroDay.description,
				match_reason: matchReasons.join('; '),
				confidence: Math.min(confidence, 100),
			};
		}

		return null;
	}

	/**
	 * Check if enriched data indicates clean/unknown
	 */
	private isEnrichedDataClean(enrichedData: any): boolean {
		const abuseScore = enrichedData.abuseipdb?.score || 0;
		const vtDetections = enrichedData.virustotal?.detections || 0;
		const fraudScore = enrichedData.ipqualityscore?.fraud_score || 0;

		// Consider "clean" if all scores are low
		return abuseScore < 20 && vtDetections === 0 && fraudScore < 50;
	}

	/**
	 * Check if TTP is related to pattern
	 */
	private isTTPRelatedToPattern(ttp: string, pattern: string): boolean {
		// Simple mapping of MITRE ATT&CK techniques to patterns
		const ttpMappings: { [key: string]: string[] } = {
			T1059: ['powershell', 'cmd.exe', 'bash', 'script'], // Command and Scripting Interpreter
			T1027: ['base64', 'encoded', 'obfuscated'], // Obfuscated Files or Information
			T1055: ['injection', 'process'], // Process Injection
			T1105: ['download', 'wget', 'curl'], // Ingress Tool Transfer
			T1078: ['login', 'credential', 'authentication'], // Valid Accounts
			T1486: ['ransom', 'encrypt'], // Data Encrypted for Impact
			T1566: ['phishing', 'email', 'attachment'], // Phishing
			T1190: ['exploit', 'vulnerability'], // Exploit Public-Facing Application
		};

		// Extract base technique (without sub-technique)
		const baseTTP = ttp.split('.')[0];

		// Check if pattern matches any keywords for this TTP
		const keywords = ttpMappings[baseTTP] || [];
		return keywords.some(keyword => pattern.includes(keyword));
	}

	/**
	 * Get zero-day statistics
	 */
	getZeroDayStats(memory: Memory): {
		total: number;
		critical: number;
		exploited_in_wild: number;
		avg_age_days: number;
	} {
		const zeroDays = memory.talos_intelligence.zero_days;

		if (!zeroDays || zeroDays.length === 0) {
			return { total: 0, critical: 0, exploited_in_wild: 0, avg_age_days: 0 };
		}

		const critical = zeroDays.filter((zd: any) => zd.severity === 'critical').length;
		const exploited = zeroDays.filter((zd: any) => zd.exploited_in_wild).length;
		const avgAge =
			zeroDays.reduce((sum: number, zd: any) => sum + (zd.age_days || 0), 0) / zeroDays.length;

		return {
			total: zeroDays.length,
			critical,
			exploited_in_wild: exploited,
			avg_age_days: Math.round(avgAge),
		};
	}
}
