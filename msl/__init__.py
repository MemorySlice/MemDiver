"""Define the Memory Slice format and its decoded record types.

Use the integrity verifier to check BLAKE3 or SHA-256 block chains.
The reader decodes Zstandard or LZ4 payloads when their flags request it.
"""

from .enums import (
    BLOCK_HEADER_SIZE,
    BLOCK_MAGIC,
    EXTENSION_FORBIDDEN_TYPES,
    FILE_HEADER_SIZE,
    FILE_MAGIC,
    ArchType,
    BlockFlag,
    BlockType,
    CompAlgo,
    Confidence,
    Endianness,
    HeaderFlag,
    KeyState,
    MslKeyType,
    MslProtocol,
    OSType,
    PageState,
    Protection,
    RegionType,
    ThreadState,
    VasNameSource,
)
from .page_map import PageInterval
from .types import (
    MslBlockHeader,
    MslConnectionEntry,
    MslConnectionTable,
    MslEncryptedError,
    ExtensionSegment,
    MslEndOfCapture,
    MslEndOfExtension,
    MslFileHeader,
    MslGenericBlock,
    MslHandleEntry,
    MslHandleTable,
    MslImportProvenance,
    MslKeyHint,
    MslMemoryRegion,
    MslModuleEntry,
    MslModuleIndexEntry,
    MslModuleListIndex,
    MslParseError,
    MslProcessEntry,
    MslProcessIdentity,
    MslProcessTable,
    MslRelatedDump,
    MslThreadContext,
    MslThreadRegister,
    MslVasEntry,
    MslVasMap,
)
