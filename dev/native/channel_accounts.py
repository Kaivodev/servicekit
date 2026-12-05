"""Private simulator inputs for the native ABI v4 reference channels."""
import json
import secrets
import string
import subprocess

from stack_config import dump

ACCOUNTS = {"wechat-v3": "wechat-demo", "epay-v2": "epay2-demo"}


def credential_fields(plugins, style, role):
    manifest = json.loads((plugins / style / role / "manifest.json").read_bytes())
    code = style.replace("-", "_") + ("_verify" if role == "verify" else "")
    fields = manifest.get("credentials")
    kinds = ["rsa-private", "rsa-public-set"]
    if style == "wechat-v3" and role == "trade":
        kinds.append("shared")
    if (manifest.get("code") != code or manifest.get("abi_version") != 4 or
            manifest.get("type") != ("payment" if role == "trade" else "verification") or
            not isinstance(fields, dict) or sorted(fields.values()) != sorted(kinds)):
        raise ValueError(f"unsupported {style} {role} credential declaration")
    return fields


def private_key():
    return subprocess.check_output(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                                   stderr=subprocess.DEVNULL).decode("ascii")


def public_key(key):
    return subprocess.check_output(["openssl", "pkey", "-pubout", "-passin", "pass:"], input=key.encode("ascii"),
                                   stderr=subprocess.DEVNULL).decode("ascii")


def new_account(style):
    account = dict(id=ACCOUNTS[style], style=style, upstream_private_key_pem=private_key(),
                   upstream_secondary_private_key_pem=private_key())
    if style == "epay-v2":
        account["pid"] = 1002
    else:
        def serial():
            return "PUB_KEY_ID_" + "".join(secrets.choice("0123456789") for _ in range(32))

        account.update(mchid="1900001003", appid="wx" + secrets.token_hex(8), code_url_scheme="http",
                       merchant_serial_no=secrets.token_hex(20).upper(), query_serial_no=secrets.token_hex(20).upper(),
                       upstream_serial_no=serial(), upstream_secondary_serial_no=serial(), api_v3_key="".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32)))
    return account


def handoff_values(account, private, fields):
    primary = account.get("upstream_serial_no", "primary")
    secondary = account.get("upstream_secondary_serial_no", "secondary")
    keys = {primary: public_key(account["upstream_private_key_pem"]),
            secondary: public_key(account["upstream_secondary_private_key_pem"])}
    # The gateway's canonical JSON encodes each LF in a PEM as a four-digit escape.
    public_set = json.dumps(keys, sort_keys=True, separators=(",", ":")).replace(r"\n", r"\u000a")
    values = {"rsa-private": private, "rsa-public-set": public_set, "shared": account.get("api_v3_key")}
    return {name: values[kind] for name, kind in fields.items()}


def install_account(root, plugins, style):
    fields = {role: credential_fields(plugins, style, role) for role in ("trade", "verify")}
    sim_path = root / "inputs/upstream-sim/config.json"
    folder = root / "handoff" / style
    paths = {role: folder / (role + ".json") for role in fields}
    if any(path.is_symlink() for path in (sim_path.parent.parent, sim_path.parent, sim_path,
                                          folder.parent, folder, *paths.values())):
        raise ValueError("unexpected symlink in native simulator inputs")
    sim = json.loads(sim_path.read_bytes())
    accounts = sim["accounts"]
    matches = [a for a in accounts if a["id"] == ACCOUNTS[style]]
    if len(matches) > 1 or matches and matches[0].get("style") != style:
        raise ValueError(f"simulator account ID conflict for {style}")
    existing = bool(matches)
    if not existing and (root / (style + ".enabled")).exists():
        raise ValueError(f"restore the original {style} simulator account before retrying")
    account = matches[0] if existing else new_account(style)
    identity = "mchid" if style == "wechat-v3" else "pid"
    if (identity not in account or any(a is not account and a.get(identity) == account[identity] for a in accounts)
            or not all(account.get(k) for k in ("upstream_private_key_pem", "upstream_secondary_private_key_pem"))):
        raise ValueError(f"incomplete or conflicting {style} simulator account")

    handoffs = {}
    for role, public_field in (("trade", "request_public_key_pem"), ("verify", "query_public_key_pem")):
        path = paths[role]
        if existing:
            if not path.is_file():
                raise ValueError(f"restore the original {style} {role} handoff before retrying")
            current = json.loads(path.read_bytes())
            private = current.get(next(name for name, kind in fields[role].items() if kind == "rsa-private"))
            if not isinstance(private, str) or public_key(private) != account.get(public_field):
                raise ValueError(f"{style} {role} handoff does not match the simulator signer")
        else:
            private = private_key()
            account[public_field] = public_key(private)
        handoffs[role] = handoff_values(account, private, fields[role])
        if existing and current != handoffs[role]:
            raise ValueError(f"{style} {role} handoff does not match the simulator credentials")

    folder.mkdir(mode=0o700, exist_ok=True)
    for directory in (sim_path.parent, folder.parent, folder):
        directory.chmod(0o700)
    if existing:
        for path in (sim_path, *paths.values()):
            path.chmod(0o600)
        return
    # Commit the simulator account last. Until then a retry can replace both
    # unpublished handoffs. Once installed, its signer keys must be preserved.
    for role, path in paths.items():
        dump(path, handoffs[role], mode=0o600)
    accounts.append(account)
    dump(sim_path, sim, mode=0o600)
