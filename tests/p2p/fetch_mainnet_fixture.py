"""Extend a local mainnet replay fixture with canonical explorer block bytes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


EXPLORER = "https://explorer.scruple.money/api/block/{}"
FIXTURE = Path(__file__).with_name("fixtures") / "mainnet-prefix.json"


def fetch(height):
    request = Request(EXPLORER.format(height), headers={
        "Accept": "application/json",
        "User-Agent": "Scruple-C-mainnet-replay/1.0",
    })
    for attempt in range(6):
        try:
            with urlopen(request, timeout=40) as response:
                block = json.load(response)["block"]
            if block.get("height") != height or not block.get("raw_hex"):
                raise ValueError(f"Explorer returned an incomplete block at height {height}")
            return {"height": height, "hash": block["hash"], "raw_hex": block["raw_hex"]}
        except (HTTPError, URLError, TimeoutError):
            if attempt == 5:
                raise
            time.sleep(1 + attempt * 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("through", type=int, help="last block height to fetch")
    parser.add_argument("output", type=Path, help="output JSON fixture path")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    if args.through < 1 or not 1 <= args.workers <= 8:
        parser.error("through must be positive and workers must be 1–8")

    rows = json.loads(FIXTURE.read_text())
    expected = list(range(1, len(rows) + 1))
    if [row["height"] for row in rows] != expected or args.through < len(rows):
        parser.error("the checked-in prefix must be contiguous and no higher than through")
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows.extend(pool.map(fetch, range(len(rows) + 1, args.through + 1)))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(rows, separators=(",", ":")))
    print(f"Fetched blocks 1–{args.through} ({args.output.stat().st_size} bytes).")


if __name__ == "__main__":
    main()
