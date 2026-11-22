"""MCP tools: format oracles as a BYO-oracle source.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

from typing import List, Optional

from memdiver.app import tools_format_oracle

from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: format oracles as a BYO-oracle source."""
    # -- format oracles as a BYO-oracle source (C1) ---------------------------
    @mcp.tool()
    def format_oracles() -> str:
        """The shipped format oracles: kind, candidate key lengths, cost per verify (us),
        the evidence (sample) each needs, and ``unique`` (one sample admits one key).

        A kind is what ``synthesize_vol3_plugin(oracle_kind=...)`` and
        ``format_oracle_spec`` take.
        """
        return tools_format_oracle.list_format_oracles_result()

    @mcp.tool()
    def suggest_format_oracle(dump_path: str) -> str:
        """Which format oracle fits ``dump_path``, and WHY (``suggestion`` may be null).

        Signals, strongest first: the run's meta.json gocryptfs vault (the sample
        is one of the vault's own files), an ``.msl`` KEY_HINT, the process
        exe / module list (e.g. ``libssh.so`` -> ssh-kdf-consistency). Read
        ``reason`` before using it; ``sample_needed`` says what evidence to find
        when no sample could be derived.
        """
        return tools_format_oracle.suggest_format_oracle_result(dump_path)

    @mcp.tool()
    def format_oracle_spec(
        kind: str, oracle_sample_path: Optional[str] = None,
        sample_b64: Optional[str] = None, params: Optional[dict] = None,
        candidates_hex: Optional[List[str]] = None,
    ) -> str:
        """Build format oracle ``kind`` from its evidence and return the BYO-oracle spec.

        ``oracle_sample_path`` is a ready sample or the artefact it is packed from
        (a gocryptfs vault file/dir, a raw LUKS header); ``sample_b64`` the blob
        itself. The reply's ``oracle_path`` + ``oracle_config`` go straight into
        ``brute_force`` / ``n_sweep``. ``candidates_hex`` (max 64) are graded
        (proven / rejected / error + detail) and never echoed back.
        """
        return tools_format_oracle.format_oracle_spec_result(
            kind, oracle_sample_path=oracle_sample_path, sample_b64=sample_b64,
            params=params, candidates_hex=candidates_hex)
