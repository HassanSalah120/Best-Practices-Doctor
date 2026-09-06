"""Semantic token matching for paths, route descriptors, and symbol names."""

from __future__ import annotations

import re
from collections.abc import Iterable


def semantic_words(*values: object) -> list[str]:
    text = " ".join(str(value or "") for value in values)
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text)
    text = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", text)
    return re.findall(r"[a-z0-9]+", text.lower())


def _raw_segments(*values: object) -> set[str]:
    """Preserve compact identifiers such as GitHub alongside camel-case words."""
    text = " ".join(str(value or "") for value in values)
    return {segment.lower() for segment in re.findall(r"[A-Za-z0-9]+", text)}


def contains_concept(values: object | Iterable[object], concepts: Iterable[str]) -> bool:
    return bool(matched_concepts(values, concepts))


def matched_concepts(values: object | Iterable[object], concepts: Iterable[str]) -> list[str]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        payload = [values]
    else:
        payload = list(values)
    words = semantic_words(*payload)
    word_set = set(words)
    token_set = word_set | _raw_segments(*payload)
    matched: list[str] = []
    for concept in concepts:
        parts = semantic_words(concept)
        if not parts:
            continue
        if len(parts) == 1:
            token = parts[0]
            variants = {token, f"{token}s", f"{token}es"}
            if token.endswith("y"):
                variants.add(f"{token[:-1]}ies")
            if token_set & variants:
                matched.append(str(concept))
            continue
        width = len(parts)
        if any(words[index:index + width] == parts for index in range(0, len(words) - width + 1)):
            matched.append(str(concept))
    return matched
