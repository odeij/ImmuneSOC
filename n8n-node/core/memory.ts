/**
 * Memory Manager
 * Manages JSON knowledge base for learning and adaptation
 */

import * as fs from 'fs';
import * as path from 'path';

export interface Memory {
	version: string;
	last_updated: string;
	statistics: {
		total_incidents: number;
		true_positives: number;
		false_positives: number;
		total_analyses: number;
		model_agreement_rate: number;
	};
	learned_patterns: {
		attack_patterns: AttackPattern[];
		iocs: {
			ips: string[];
			domains: string[];
			urls: string[];
			file_hashes: string[];
			email_addresses: string[];
		};
	};
	talos_intelligence: {
		zero_days: any[];
		cves: { [key: string]: any };
		last_update: string | null;
	};
	model_performance: {
		gpt4: ModelStats;
		deepseek: ModelStats;
		agreement_metrics: {
			total_comparisons: number;
			agreements: number;
			disagreements: number;
			agreement_rate: number;
		};
	};
	false_positives: FalsePositive[];
	contextual_rules: ContextualRule[];
	incidents: Incident[];
}

export interface AttackPattern {
	pattern_id: string;
	name: string;
	indicators: string[];
	behavior: string;
	confirmed_by_both_models: boolean;
	true_positives: number;
	false_positives: number;
	confidence: number;
	created_at: string;
}

export interface ModelStats {
	total_analyses: number;
	true_positives: number;
	false_positives: number;
	true_negatives: number;
	false_negatives: number;
	accuracy: number;
	precision: number;
	recall: number;
}

export interface FalsePositive {
	id: string;
	log_entry: any;
	timestamp: string;
	reason: string;
}

export interface ContextualRule {
	id: string;
	condition: string;
	action: string;
	created_at: string;
}

export interface Incident {
	id: string;
	timestamp: string;
	log_entry: any;
	gpt4_verdict: string;
	deepseek_verdict: string;
	consensus: boolean;
	final_classification: string;
	talos_cve?: string;
	sandbox_executed: boolean;
	sandbox_verdict?: string;
	confidence: string;
}

export class MemoryManager {
	private memoryPath: string;
	private memory: Memory | null = null;

	constructor(memoryPath?: string) {
		this.memoryPath = memoryPath || path.join(__dirname, '../../memory/knowledge.json');
	}

	/**
	 * Load memory from disk
	 */
	load(): Memory {
		try {
			if (!fs.existsSync(this.memoryPath)) {
				console.log('Memory file not found, creating new one');
				this.memory = this.createEmptyMemory();
				this.save();
				return this.memory;
			}

			const data = fs.readFileSync(this.memoryPath, 'utf-8');
			this.memory = JSON.parse(data);
			console.log(`Memory loaded: ${this.memory!.statistics.total_incidents} incidents`);
			return this.memory!;
		} catch (error) {
			console.error('Error loading memory:', error);
			this.memory = this.createEmptyMemory();
			return this.memory;
		}
	}

	/**
	 * Save memory to disk
	 */
	save(): void {
		if (!this.memory) {
			return;
		}

		try {
			// Ensure directory exists
			const dir = path.dirname(this.memoryPath);
			if (!fs.existsSync(dir)) {
				fs.mkdirSync(dir, { recursive: true });
			}

			// Update timestamp
			this.memory.last_updated = new Date().toISOString();

			// Write to disk
			fs.writeFileSync(this.memoryPath, JSON.stringify(this.memory, null, 2));
			console.log('Memory saved successfully');
		} catch (error) {
			console.error('Error saving memory:', error);
		}
	}

	/**
	 * Get current memory (load if not loaded)
	 */
	getMemory(): Memory {
		if (!this.memory) {
			this.load();
		}
		return this.memory!;
	}

	/**
	 * Add incident to memory
	 */
	addIncident(incident: Incident): void {
		const memory = this.getMemory();
		memory.incidents.push(incident);
		memory.statistics.total_incidents++;
		memory.statistics.total_analyses++;

		if (incident.final_classification === 'true_positive') {
			memory.statistics.true_positives++;
		} else if (incident.final_classification === 'false_positive') {
			memory.statistics.false_positives++;
		}

		this.save();
	}

	/**
	 * Update model performance
	 */
	updateModelPerformance(model: 'gpt4' | 'deepseek', verdict: string, actual: string): void {
		const memory = this.getMemory();
		const stats = memory.model_performance[model];

		stats.total_analyses++;

		if (verdict === 'malicious' && actual === 'true_positive') {
			stats.true_positives++;
		} else if (verdict === 'malicious' && actual === 'false_positive') {
			stats.false_positives++;
		} else if (verdict === 'benign' && actual === 'false_positive') {
			stats.true_negatives++;
		} else if (verdict === 'benign' && actual === 'true_positive') {
			stats.false_negatives++;
		}

		// Recalculate metrics
		const total = stats.true_positives + stats.true_negatives + stats.false_positives + stats.false_negatives;
		if (total > 0) {
			stats.accuracy = (stats.true_positives + stats.true_negatives) / total;
			if (stats.true_positives + stats.false_positives > 0) {
				stats.precision = stats.true_positives / (stats.true_positives + stats.false_positives);
			}
			if (stats.true_positives + stats.false_negatives > 0) {
				stats.recall = stats.true_positives / (stats.true_positives + stats.false_negatives);
			}
		}

		this.save();
	}

	/**
	 * Update agreement metrics
	 */
	updateAgreementMetrics(consensus: boolean): void {
		const memory = this.getMemory();
		const metrics = memory.model_performance.agreement_metrics;

		metrics.total_comparisons++;
		if (consensus) {
			metrics.agreements++;
		} else {
			metrics.disagreements++;
		}

		metrics.agreement_rate = metrics.agreements / metrics.total_comparisons;
		memory.statistics.model_agreement_rate = metrics.agreement_rate;

		this.save();
	}

	/**
	 * Add attack pattern
	 */
	addAttackPattern(pattern: Omit<AttackPattern, 'pattern_id' | 'created_at'>): void {
		const memory = this.getMemory();

		const newPattern: AttackPattern = {
			...pattern,
			pattern_id: `pattern_${Date.now()}`,
			created_at: new Date().toISOString(),
		};

		memory.learned_patterns.attack_patterns.push(newPattern);
		this.save();
	}

	/**
	 * Check for similar patterns
	 */
	findSimilarPatterns(indicators: string[]): AttackPattern[] {
		const memory = this.getMemory();
		const patterns = memory.learned_patterns.attack_patterns;

		return patterns.filter(pattern => {
			const matchCount = indicators.filter(ind =>
				pattern.indicators.some(pInd => pInd.includes(ind) || ind.includes(pInd))
			).length;

			// Return if at least 50% of indicators match
			return matchCount / indicators.length >= 0.5;
		});
	}

	/**
	 * Create empty memory structure
	 */
	private createEmptyMemory(): Memory {
		return {
			version: '1.0.0',
			last_updated: new Date().toISOString(),
			statistics: {
				total_incidents: 0,
				true_positives: 0,
				false_positives: 0,
				total_analyses: 0,
				model_agreement_rate: 0.0,
			},
			learned_patterns: {
				attack_patterns: [],
				iocs: {
					ips: [],
					domains: [],
					urls: [],
					file_hashes: [],
					email_addresses: [],
				},
			},
			talos_intelligence: {
				zero_days: [],
				cves: {},
				last_update: null,
			},
			model_performance: {
				gpt4: this.createEmptyModelStats(),
				deepseek: this.createEmptyModelStats(),
				agreement_metrics: {
					total_comparisons: 0,
					agreements: 0,
					disagreements: 0,
					agreement_rate: 0.0,
				},
			},
			false_positives: [],
			contextual_rules: [],
			incidents: [],
		};
	}

	private createEmptyModelStats(): ModelStats {
		return {
			total_analyses: 0,
			true_positives: 0,
			false_positives: 0,
			true_negatives: 0,
			false_negatives: 0,
			accuracy: 0.0,
			precision: 0.0,
			recall: 0.0,
		};
	}
}
