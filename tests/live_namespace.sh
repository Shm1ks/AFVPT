#!/bin/sh
# Запуск из корня проекта. Все сетевые настройки меняются только внутри unshare.
set -eu
exec unshare --user --map-root-user --net -- sh -eu <<'INNER'
ip link set lo up
nft -f - <<'NFT'
table ip test_vpnfilter {
    chain output {
        type filter hook output priority 0; policy accept;
        oifname "lo" ip daddr 127.0.0.1 udp dport 42000 queue num 123
    }
}
NFT
python3 - <<'PY'
import json
import socket
import subprocess

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
    receiver.bind(("127.0.0.1", 42000))
    receiver.settimeout(0.6)
    for block in (False, True):
        cmd = ["./vpnfilter", "--queue", "123"] + (["--block"] if block else [])
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            startup = p.stderr.readline()
            if "NFQUEUE 123:" not in startup:
                raise RuntimeError(startup)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                for payload in (b"\x00\xffAB", b"pass"):
                    try:
                        sender.sendto(payload, receiver.getsockname())
                    except PermissionError:
                        if not (block and payload.startswith(b"\x00")):
                            raise
                    try:
                        got = receiver.recv(100)
                    except socket.timeout:
                        got = None
                    expected = None if block and payload.startswith(b"\x00") else payload
                    assert got == expected, (got, expected)
        finally:
            if p.poll() is None:
                p.terminate()
            out, err = p.communicate(timeout=5)
        assert p.returncode == 0, err
        rows = [json.loads(s) for s in out.splitlines()]
        assert [r["calculated"] for r in rows] == ["DROP", "ALLOW"], rows
        assert [r["actual"] for r in rows] == ["NF_DROP" if block else "NF_ACCEPT", "NF_ACCEPT"], rows
        print("OK", cmd)
PY
INNER
