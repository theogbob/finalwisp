"""v2 compatibility mode for compat scripts (default on after v2 cutover; pass --v1 for v1.6.0). Stdlib only.

Accepts optional --v2 (default) or --v1 anywhere in argv; the flag is removed before the script reads sys.argv.
With v2 active:
  args(argv)  the server argv without the v1-only flags v2 dropped (DROPPED: flag -> how many values follow it)
  key(k)      a v1 ev=metrics key under its v2 name (KEYS; None = v2 has no such counter)
  skip(m)     prints "SKIP v2: m" in place of a check of a dropped v1 feature or of v1-only wording
Only dropped features and v1 output wording are skipped; behavior both versions share is checked the same way."""
import sys

V2 = "--v1" not in sys.argv
while "--v2" in sys.argv:
    sys.argv.remove("--v2")
while "--v1" in sys.argv:
    sys.argv.remove("--v1")

DROPPED = {"--balance": 0, "--auto-balance": 0, "--log-conns": 0, "--log-streams": 0, "--allow-embedded-v4": 0,
           "--conn-share": 0, "--download-rate": 1, "--tls-rekey-records": 1,
           "--stream-rate-per-dest": 1, "--stream-rate-per-dest-minute": 1}

KEYS = {"refuse_policy": "policy", "refuse_conns": "refuse_max_conns", "refuse_limit": "refuse_max_streams",
        "refuse_fd_conns": "refuse_fd", "refuse_fd": "refuse_fd_streams", "refuse_mark_conns": "refuse_admit",
        "connect_fail": "close_44",
        "conns_reserved": None, "conns_max": None, "accept_err_fd": None, "fd_granted": None, "fd_limit": None,
        "refuse_dest_rate": None, "refuse_share_conns": None, "shed_holder": None, "dead_peers": None}


def args(argv):
    if not V2:
        return list(argv)
    out, it = [], iter(argv)
    for a in it:
        name, eq, _ = a.partition("=")
        if name in DROPPED:
            for _ in range(0 if eq else DROPPED[name]):
                next(it, None)
            continue
        out.append(a)
    return out


def key(k):
    if not V2:
        return k
    v = KEYS.get(k, k)
    return v if v is not None else "-v1-only-" + k  # a name no metrics line carries: the lookup finds nothing


def skip(m):
    print(f"SKIP v2: {m}", flush=True)
