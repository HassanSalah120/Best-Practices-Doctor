"""
Concurrent Suppression Transaction Tests

Verifies that concurrent suppression additions and modifications
use file locking and atomic writes to prevent lost updates or corruption.
"""

import concurrent.futures
from pathlib import Path

import pytest

from core.suppression import SuppressionManager


def test_concurrent_suppression_additions(tmp_path: Path):
    """20 concurrent threads adding suppressions to the same project must preserve all 20 rules."""
    num_threads = 20

    def _worker(index: int) -> str:
        manager = SuppressionManager(tmp_path)
        rule = manager.add_suppression(
            rule_id=f"rule-{index}",
            file_pattern=f"src/file_{index}.php",
            reason=f"Concurrent test {index}",
        )
        return rule.id

    with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
        futures = [executor.submit(_worker, i) for i in range(num_threads)]
        created_ids = [f.result() for f in concurrent.futures.as_completed(futures)]

    assert len(created_ids) == num_threads

    # Verify that the final persisted file contains all 20 rules without lost updates
    final_manager = SuppressionManager(tmp_path)
    rules = final_manager.list_suppressions()
    persisted_ids = {r.id for r in rules}

    assert len(rules) == num_threads, f"Expected {num_threads} suppressions, found {len(rules)} (lost update detected!)"
    for cid in created_ids:
        assert cid in persisted_ids, f"Suppression {cid} was lost during concurrent writes"


def test_concurrent_suppression_bulk_additions(tmp_path: Path):
    """Multiple threads adding batches of suppressions simultaneously."""
    num_threads = 5
    batch_size = 4

    def _worker(thread_idx: int) -> list[str]:
        manager = SuppressionManager(tmp_path)
        batch = [
            {
                "rule_id": f"batch-rule-{thread_idx}-{i}",
                "file_pattern": f"src/batch_{thread_idx}_{i}.php",
                "reason": f"Batch worker {thread_idx}",
            }
            for i in range(batch_size)
        ]
        created = manager.add_suppressions_bulk(batch)
        return [r.id for r in created]

    with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
        futures = [executor.submit(_worker, i) for i in range(num_threads)]
        all_ids = []
        for f in concurrent.futures.as_completed(futures):
            all_ids.extend(f.result())

    expected_total = num_threads * batch_size
    assert len(all_ids) == expected_total

    final_manager = SuppressionManager(tmp_path)
    rules = final_manager.list_suppressions()
    assert len(rules) == expected_total, f"Expected {expected_total} rules, found {len(rules)}"
