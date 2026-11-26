"""Expose format-oracle selection and configuration through MCP."""

from typing import List, Optional

from memdiver.app import tools_format_oracle

from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register format-oracle discovery and configuration tools."""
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
        """Suggest a format oracle from the capture and its metadata.

        Read ``reason`` for the evidence supporting the suggestion.
        If the tool cannot derive a sample, ``sample_needed`` explains
        which evidence to supply.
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
