"""Shannon entropy calculation for static file inspection."""

import math
from collections import Counter


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (bits per byte, range 0.0 to 8.0) of raw bytes."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 4)
