"""
Talos Intelligence Updater
Periodically fetch Talos intelligence and update knowledge base
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from parser import TalosParser
from dataclasses import asdict

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class TalosUpdater:
    """Update knowledge base with Talos intelligence"""

    def __init__(self, memory_path: str = "../memory/knowledge.json"):
        self.memory_path = Path(memory_path)
        self.parser = TalosParser()

    def update(self, days: int = 30, max_age_days: int = 90):
        """
        Update knowledge base with latest Talos intelligence

        Args:
            days: Number of days to fetch new reports
            max_age_days: Maximum age to keep reports in memory
        """
        logger.info("Starting Talos intelligence update")

        try:
            # Load existing memory
            memory = self._load_memory()

            # Fetch new zero-day reports
            logger.info(f"Fetching zero-day reports from last {days} days")
            new_zero_days = self.parser.fetch_zero_day_reports(days=days)

            # Update zero-days in memory
            existing_cves = {zd['cve'] for zd in memory['talos_intelligence']['zero_days']}

            added_count = 0
            for zero_day in new_zero_days:
                if zero_day.cve not in existing_cves:
                    memory['talos_intelligence']['zero_days'].append(asdict(zero_day))
                    added_count += 1
                    logger.info(f"Added new zero-day: {zero_day.cve}")

            # Prune old entries
            pruned_count = self._prune_old_entries(
                memory['talos_intelligence']['zero_days'],
                max_age_days
            )

            # Update CVE index
            self._update_cve_index(memory)

            # Update last update timestamp
            memory['talos_intelligence']['last_update'] = datetime.utcnow().isoformat()
            memory['last_updated'] = datetime.utcnow().isoformat()

            # Save updated memory
            self._save_memory(memory)

            logger.info(f"Talos update completed: {added_count} added, {pruned_count} pruned")
            logger.info(f"Total zero-days in memory: {len(memory['talos_intelligence']['zero_days'])}")

            return {
                "status": "success",
                "added": added_count,
                "pruned": pruned_count,
                "total": len(memory['talos_intelligence']['zero_days'])
            }

        except Exception as e:
            logger.error(f"Talos update failed: {str(e)}")
            return {
                "status": "error",
                "error": str(e)
            }

    def _load_memory(self) -> dict:
        """Load memory from JSON file"""
        try:
            with open(self.memory_path, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.warning("Memory file not found, creating new one")
            return self._create_empty_memory()
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in memory file: {str(e)}")
            raise

    def _save_memory(self, memory: dict):
        """Save memory to JSON file"""
        with open(self.memory_path, 'w') as f:
            json.dump(memory, f, indent=2)

    def _create_empty_memory(self) -> dict:
        """Create empty memory structure"""
        return {
            "version": "1.0.0",
            "last_updated": datetime.utcnow().isoformat(),
            "statistics": {
                "total_incidents": 0,
                "true_positives": 0,
                "false_positives": 0
            },
            "learned_patterns": {
                "attack_patterns": [],
                "iocs": {
                    "ips": [],
                    "domains": [],
                    "urls": [],
                    "file_hashes": []
                }
            },
            "talos_intelligence": {
                "zero_days": [],
                "cves": {},
                "last_update": None
            },
            "model_performance": {
                "gpt4": {},
                "deepseek": {},
                "agreement_metrics": {}
            },
            "false_positives": [],
            "contextual_rules": [],
            "incidents": []
        }

    def _prune_old_entries(self, zero_days: list, max_age_days: int) -> int:
        """Remove entries older than max_age_days"""
        initial_count = len(zero_days)

        # Filter out old entries
        zero_days[:] = [
            zd for zd in zero_days
            if zd['age_days'] < max_age_days
        ]

        pruned_count = initial_count - len(zero_days)

        if pruned_count > 0:
            logger.info(f"Pruned {pruned_count} old zero-day entries (>{max_age_days} days)")

        return pruned_count

    def _update_cve_index(self, memory: dict):
        """Update CVE index for quick lookup"""
        cve_index = {}

        for zero_day in memory['talos_intelligence']['zero_days']:
            cve_index[zero_day['cve']] = {
                "title": zero_day['title'],
                "severity": zero_day['severity'],
                "url": zero_day['url'],
                "exploited_in_wild": zero_day['exploited_in_wild'],
                "age_days": zero_day['age_days']
            }

        memory['talos_intelligence']['cves'] = cve_index

def main():
    """Run updater"""
    import sys

    # Parse command line arguments
    days = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    max_age = int(sys.argv[2]) if len(sys.argv) > 2 else 90

    updater = TalosUpdater()
    result = updater.update(days=days, max_age_days=max_age)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
