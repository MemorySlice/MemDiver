"""CLI ``memdiver emit-plugin-scudo``: the Volatility 3 plugin of a finished Scudo run."""

from __future__ import annotations

import argparse
import sys

__all__ = ["_cmd_emit_plugin_scudo"]


def _cmd_emit_plugin_scudo(args: argparse.Namespace) -> int:
    """Learn, write and test the ``scudo_block`` plugin (``app.tools_emit_scudo``).

    Prints the plugin path, the per-run test counts and every diagnostic to
    stderr. The exit code is 0 when the plugin is written, also when the test
    pass reports keys the plugin could not prove from memory (``pcap_only``).
    """
    from memdiver.app.tools_emit_scudo import emit_plugin_scudo

    test_pcaps = ([None if p in ("-", "") else p for p in args.test_pcaps]
                  if args.test_pcaps else None)
    result = emit_plugin_scudo(
        dump_paths=args.dumps, hits_path=args.hits, candidates_path=args.candidates,
        output_dir=args.output_dir, name=args.name, description=args.description,
        oracle_path=args.oracle_path, oracle_config_path=args.oracle_config_path,
        pcap_path=args.pcap_path, test_pcaps=test_pcaps, resource_type=args.resource_type,
        test=args.test, mask=args.mask, key_file=args.key_file,
        passphrase=args.passphrase, kem_key_file=args.kem_key_file)
    print(f"wrote vol3 plugin {result['plugin_path']}", file=sys.stderr)
    for site in result.get("sites") or ():
        labels = ", ".join(f"{k['label']} ({'/'.join(k['chains']) or 'no proof'})"
                           for k in site["keys"])
        print(f"site {site['signature']}: {labels}", file=sys.stderr)
    test = result.get("test")
    if test:
        print(f"test: {test['tested']}/{test['dumps']} dumps tested, {test['both']} key(s) "
              f"proven from memory and by the oracle, {test['pcap_only']} by the oracle "
              f"only, {test['memory_only']} from memory only, {test['unverified']} "
              f"unverified (report {result['test_path']})", file=sys.stderr)
    for diagnostic in result.get("diagnostics") or ():
        print(f"warning [{diagnostic.get('code')}]: {diagnostic.get('message')}",
              file=sys.stderr)
    print(f"run it: {result['vol_command']}", file=sys.stderr)
    return 0
