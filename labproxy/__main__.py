"""Start LabProxy: python -m labproxy"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from labproxy.config import ConfigError, load_config
from labproxy.console import emit, warn_once


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="LabProxy — localhost intercepting proxy for lab systems you own."
    )
    parser.add_argument("--config", type=Path, default=None, help="path to config.json")
    parser.add_argument("--self-test", action="store_true", help="check rules, config, and commands")
    args = parser.parse_args(argv)

    if args.self_test:
        from labproxy.selftest import run

        return run()

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        emit(f"config error: {exc}")
        return 2

    warn_once()
    emit(f"config     {config.source}")

    try:
        from mitmproxy.options import Options
        from mitmproxy.tools.dump import DumpMaster
    except ImportError:
        emit("LabProxy needs mitmproxy. From this folder run: pip install -r requirements.txt")
        return 1

    from labproxy.addon import LabProxy

    async def serve() -> None:
        try:
            options = Options(listen_host=config.listen_host, listen_port=config.listen_port)
        except TypeError:
            options = Options()
            options.update(listen_host=config.listen_host, listen_port=config.listen_port)
        master = DumpMaster(options, with_termlog=True, with_dumper=False)
        master.addons.add(LabProxy(config))
        await master.run()

    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        emit("")
        emit("LabProxy stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
