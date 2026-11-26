"""JsonExporter - export patterns as JSON signature files."""

import json
import logging
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger("memdiver.architect.json_exporter")


class JsonExporter:
    """Export byte patterns as JSON signatures compatible with pattern_loader."""

    @staticmethod
    def export(
        pattern: dict,
        library: str = "",
        tls_version: str = "",
        description: str = "",
        structural_rules: Optional[Dict[str, List[dict]]] = None,
    ) -> dict:
        """Build a signature dictionary from the pattern and optional rules.

        Use library and TLS version values to constrain applicability.
        The before and after rules go in the signature's pattern fields.
        Record the wildcard string and static-byte ratio as metadata.
        """
        name = pattern.get("name", "unnamed")
        length = pattern.get("length", 32)

        signature = {
            "name": name,
            "description": description or f"MemDiver pattern: {name}",
            "applicable_to": {},
            "key_spec": {
                "length": length,
                "entropy_min": 4.5,
            },
            "pattern": structural_rules or {"before": [], "after": []},
            "metadata": {
                "generated_by": "MemDiver",
                "static_ratio": pattern.get("static_ratio", 0),
                "wildcard_pattern": pattern.get("wildcard_pattern", ""),
            },
        }

        if library:
            signature["applicable_to"]["libraries"] = [library]
        if tls_version:
            signature["applicable_to"]["protocol_versions"] = [tls_version]

        logger.info("Exported JSON signature: %s", name)
        return signature

    @staticmethod
    def save(signature: dict, output_path: Path) -> None:
        """Write an indented JSON signature, replacing any existing output file."""
        with open(output_path, "w") as f:
            json.dump(signature, f, indent=4)
        logger.info("Saved signature to %s", output_path)

    @staticmethod
    def to_string(signature: dict) -> str:
        """Convert a signature to a formatted JSON string."""
        return json.dumps(signature, indent=4)
