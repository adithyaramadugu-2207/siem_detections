"""Shared checks for historical ATT&CK reviews. Fixtures are data only."""
import argparse
import csv
from pathlib import Path

root = Path(__file__).resolve().parents[1]


def rows(name, key):
    with (root / name).open(encoding='utf8') as f:
        records = list(csv.DictReader(f))
    index = {r[key]: r for r in records}
    assert len(records) == len(index), name
    return index


matrix = rows('kill-chain/coverage.csv', 'ATT&CK 20.1 ID')
families = rows('attack/families.csv', 'Family')


def run_reviews(reviews):
    parser = argparse.ArgumentParser(description='Run all reviews or select one by its original gap count.')
    parser.add_argument('--review', type=int, choices=sorted(reviews))
    args = parser.parse_args()
    for size, check in reviews.items():
        if args.review is None or args.review == size:
            check()
