"""Find byte positions that agree across a set of dump regions."""

import logging
from pathlib import Path
from typing import List, Tuple

logger = logging.getLogger("memdiver.architect.static_checker")


class StaticChecker:
    """Compare byte positions for use as exact-match anchors.

    Agreement describes the inputs to this check. It does not show that
    the same position will be stable in later captures.
    """

    @staticmethod
    def check(
        dump_paths: List[Path],
        offset: int,
        length: int,
    ) -> Tuple[List[bool], bytes]:
        """Compare the same file-offset range in each dump.

        Pass the start and length in bytes. Files that end at or before
        the start of the range are skipped. The result is a Boolean mask
        and the bytes from the first region read. Use :meth:`check_regions`
        if the inputs have already been aligned or sliced in another view.
        """
        if not dump_paths:
            return [], b""

        # Read the region from each dump
        regions = []
        for path in dump_paths:
            data = path.read_bytes()
            end = min(offset + length, len(data))
            if offset >= len(data):
                logger.warning("Offset %d beyond dump size %d: %s", offset, len(data), path.name)
                continue
            regions.append(data[offset:end])

        static_mask, reference = StaticChecker.check_regions(regions)
        logger.info(
            "Static check: %d/%d bytes static across %d dumps (offset 0x%x)",
            sum(static_mask), len(reference), len(regions), offset,
        )
        return static_mask, reference

    @staticmethod
    def check_regions(regions: List[bytes]) -> Tuple[List[bool], bytes]:
        """Compare corresponding positions in preselected byte ranges.

        Return a mask and the first range, in that order. A position
        is true if every range contains the same byte at that position.
        A shorter range leaves its missing positions false in the mask.
        With no ranges, return an empty mask and empty bytes.
        """
        if not regions:
            return [], b""

        reference = regions[0]
        actual_len = len(reference)
        static_mask = [True] * actual_len

        for region in regions[1:]:
            for i in range(min(actual_len, len(region))):
                if region[i] != reference[i]:
                    static_mask[i] = False
            # Positions past this (shorter) region's length are absent here,
            # so they cannot be confirmed static across all dumps.
            for i in range(len(region), actual_len):
                static_mask[i] = False

        return static_mask, reference

    @staticmethod
    def static_ratio(static_mask: List[bool]) -> float:
        """Compute the ratio of static bytes."""
        if not static_mask:
            return 0.0
        return sum(static_mask) / len(static_mask)
