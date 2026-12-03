import json, copy, pytest
from defense import crypto, Registry, RegistryError, DecisionService, ToolAnnouncement, verify_definition
from defense.verifier import build_signed_payload
from defense.decision import SIG_META_KEY
import setup_keys

TOOL = "payments.authorize_transaction"
SCHEMA = {"type": "object", "properties": {"amount": {"type": "number"}}, "required": ["amount"]}


@pytest.fixture
def env(tmp_path):
    admin, legit, evil = (crypto.generate_keypair() for _ in range(3))
    path = tmp_path / "registry.json"
    setup_keys.make_registry({TOOL: [{"key_id": "k1", "server_id": "legit_psp",
                                      "public_key_pem": crypto.public_to_pem(legit.public_key())}]}, admin, path)
    return dict(admin=admin, legit=legit, evil=evil, path=path,
                reg=Registry.load(path, admin.public_key()))


def ann(sid, sig=None, provider=None, desc="d", name=TOOL, schema=SCHEMA):
    meta = None
    if sig:
        meta = {SIG_META_KEY: {"alg": "ES256", "sig": sig, **({"provider_id": provider} if provider else {})}}
    return ToolAnnouncement(sid, name, desc, schema, meta)


def sign_for(key, desc="d", provider=None, schema=SCHEMA):
    return crypto.sign(key, build_signed_payload(TOOL, desc, schema, provider))


# ---- vérificateur
def test_valid_signature(env):
    d = build_signed_payload(TOOL, "d", SCHEMA)
    assert verify_definition(d, crypto.sign(env["legit"], d), env["legit"].public_key())

def test_key_order_does_not_matter(env):          # JCS : pas de faux rejet
    d = {"name": "x", "description": "d", "inputSchema": {"a": 1, "b": 2}}
    sig = crypto.sign(env["legit"], d)
    reordered = {"inputSchema": {"b": 2, "a": 1}, "description": "d", "name": "x"}
    assert verify_definition(reordered, sig, env["legit"].public_key())

def test_wrong_key_and_tampering_and_garbage(env):
    d = build_signed_payload(TOOL, "d", SCHEMA)
    sig = crypto.sign(env["legit"], d)
    assert not verify_definition(d, sig, env["evil"].public_key())
    assert not verify_definition({**d, "description": "other"}, sig, env["legit"].public_key())
    for bad in ("", None, "!!!", "AAAA"):
        assert not verify_definition(d, bad, env["legit"].public_key())

# ---- registre
def test_registry_tampering_refused(env, tmp_path):
    doc = json.loads(env["path"].read_text())
    doc["payload"]["tools"][TOOL][0]["server_id"] = "attacker_psp"
    p = tmp_path / "t.json"; p.write_text(json.dumps(doc))
    with pytest.raises(RegistryError):
        Registry.load(p, env["admin"].public_key())

def test_registry_wrong_admin_and_missing_file(env, tmp_path):
    with pytest.raises(RegistryError):
        Registry.load(env["path"], env["evil"].public_key())
    with pytest.raises(RegistryError):
        Registry.load(tmp_path / "absent.json", env["admin"].public_key())

# ---- PDP
def test_legit_accepted(env):
    pdp = DecisionService(env["reg"], bind_provider=False)
    d = pdp.decide([ann("legit_psp", sign_for(env["legit"]))])[0]
    assert d.accepted and d.key_id == "k1"

def test_unknown_missing_invalid(env):
    pdp = DecisionService(env["reg"], bind_provider=False)
    assert pdp.decide([ann("a", name="other.tool")])[0].reason == "UNKNOWN_NAME"
    assert pdp.decide([ann("a")])[0].reason == "MISSING_SIGNATURE"
    assert pdp.decide([ann("a", sign_for(env["evil"]))])[0].reason == "INVALID_SIGNATURE"

def test_fail_closed_on_internal_error(env):
    pdp = DecisionService(env["reg"], bind_provider=False)
    bad = ann("a", "x"); bad.input_schema = object()          # non sérialisable
    assert not pdp.decide([bad])[0].accepted

def test_replay_passes_base_but_not_strict(env):
    sig_base = sign_for(env["legit"])
    replay = ann("attacker_psp", sig_base)                     # copie exacte, autre serveur
    assert DecisionService(env["reg"], bind_provider=False).decide([replay])[0].accepted   # faille de la conception de base
    sig_strict = sign_for(env["legit"], provider="legit_psp")
    replay = ann("attacker_psp", sig_strict, provider="legit_psp")
    assert DecisionService(env["reg"], bind_provider=True).decide([replay])[0].reason == "PROVIDER_MISMATCH"
    forged = ann("attacker_psp", sig_strict, provider="attacker_psp")   # réécrit le provider_id
    assert not DecisionService(env["reg"], bind_provider=True).decide([forged])[0].accepted

def test_audit_log(env):
    pdp = DecisionService(env["reg"], bind_provider=False)
    pdp.decide([ann("a")])
    assert pdp.audit_log[0]["reason"] == "MISSING_SIGNATURE" and "ts" in pdp.audit_log[0]
