"""engine.candidate_oracle: a partner-free residue protocol (WireGuard) is not capped.

``residue_top`` caps the SSH residue pass (mode C pairs every window with partner keys,
seconds per key). WireGuard mode W proves one key alone in ~2 ms, and a Go heap puts the
transport key at a different VA in every process, so its region ranks anywhere (318th and
11963rd of 19579 on the wireguard-go initiator runs): its pass covers every ranked region.
"""

from __future__ import annotations

from memdiver.engine import candidate_oracle as co

PID, BASE, REGIONS = 1, 0x4000_0000, 12


def _diff() -> dict:
    rows = [{"rank": rank, "length": 32,
             "members": [{"pid": PID, "va": BASE + 0x100 * rank}]}
            for rank in range(1, REGIONS + 1)]
    return {"members": [{"pid": PID}], "candidates": rows}


def _memory() -> list:
    data = bytes((i * 37 + 11) % 251 for i in range(0x100 * (REGIONS + 2)))
    return [(BASE, data)]


def _residue_ranks(monkeypatch, protocol: str) -> set:
    seen: set = set()
    real = co.MemberSweep._verify_pass

    def spy(self, chain, oracle, windows, partners):
        if chain.kind == co.PACKET_RESIDUE:
            seen.update(w.rank for w in windows)
        return real(self, chain, oracle, windows, partners)

    monkeypatch.setattr(co.MemberSweep, "_verify_pass", spy)
    co.candidate_sweep(_diff(), {PID: _memory()}, chains=(), lengths=[32], budget_s=None,
                       residue=True, residue_params={"protocol": protocol}, residue_top=3,
                       residue_complete=False)
    return seen


def test_wireguard_residue_pass_covers_every_ranked_region(monkeypatch):
    assert _residue_ranks(monkeypatch, "wireguard") == set(range(1, REGIONS + 1))


def test_ssh_residue_pass_keeps_its_cap(monkeypatch):
    assert _residue_ranks(monkeypatch, "ssh") == {1, 2, 3}


def test_residue_uncapped_names_only_partner_free_protocols():
    assert co.residue_uncapped(co.residue_chain({"protocol": "wireguard"}))
    assert not co.residue_uncapped(co.residue_chain())
