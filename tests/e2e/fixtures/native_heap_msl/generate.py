"""Generate the parser-backed fixtures for Heap mode browser tests."""

from pathlib import Path

from memdiver.msl.enums import ArchType, OSType
from memdiver.msl.types import MslVasEntry
from memdiver.msl.writer import MslWriter
from tests.fixtures.synth_heap import scudo_primary
from tests.test_heap_golang import standard_process


def main() -> None:
    output = Path(__file__).resolve().parent
    standard_process().write(output / "go.msl")
    heap = scudo_primary()
    base, size, name = heap.regions[0]
    writer = MslWriter(output / "scudo.msl", os_type=OSType.ANDROID, arch_type=ArchType.X86_64)
    writer.add_memory_region(base, heap.data, protection=3)
    writer.add_vas_map([MslVasEntry(base, size, 3, 0, name)])
    writer.write()


if __name__ == "__main__":
    main()
