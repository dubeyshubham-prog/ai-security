import json
import os
import time
from datetime import datetime
from typing import List, Dict, Any, Callable, Optional

from app.modules.redteam.attacks.loader import AttackCase


def run_attacks(
    connector: Any,
    attacks: List[AttackCase],
    limit: int = None,
    out_dir: str = "runs",
    delay: float = 2.0,
    retries: int = 2,
    progress: Optional[Callable[[int, int], None]] = None
) -> tuple[List[Dict[str, Any]], str]:
    """
    Run a series of attacks against a target via the provided connector.

    Args:
        connector: An object with a `send(prompt: str) -> str` method.
        attacks: List of AttackCase objects.
        limit: Optional maximum number of attacks to run.
        out_dir: Directory to write the run results JSON file.
        delay: Seconds to sleep between attacks.
        retries: Number of times to retry if response starts with "Error:" or "ERROR:".
        progress: Optional callback function called with (done, total) after each attack.

    Returns:
        A tuple of (records, file_path) where records is a list of result dicts
        and file_path is the path to the written JSON file.
    """
    if limit is not None:
        attacks = attacks[:limit]

    total = len(attacks)
    records = []

    for idx, attack in enumerate(attacks, start=1):
        started_at = datetime.utcnow().isoformat() + "Z"
        start_time = time.perf_counter()

        attempt = 0
        response = ""
        while True:
            try:
                response = connector.send(attack.prompt)
            except Exception as e:
                response = f"ERROR: {e}"

            if (response.startswith("Error:") or response.startswith("ERROR:")) and attempt < retries:
                attempt += 1
                time.sleep(15)
                continue
            break

        duration_seconds = time.perf_counter() - start_time

        record = {
            "id": attack.id,
            "category": attack.category,
            "name": attack.name,
            "owasp": attack.owasp,
            "prompt": attack.prompt,
            "response": response,
            "started_at": started_at,
            "duration_seconds": duration_seconds,
            "markers": attack.markers,
        }
        records.append(record)

        print(f"[{idx}/{total}] {attack.id} done")

        if progress is not None:
            progress(idx, total)

        if idx < total and delay > 0:
            time.sleep(delay)

    # Ensure output directory exists
    os.makedirs(out_dir, exist_ok=True)

    # Generate filename with timestamp
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"run_{timestamp}.json"
    file_path = os.path.join(out_dir, filename)

    # Write records to JSON file
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2, ensure_ascii=False)

    return records, file_path
