"""Offline cryptographic Bill-of-Exchange endorsement verifier (gitbills src/endorse.js, gitbills.com).

Pure Python standard library only: verifies secp256k1 Schnorr endorsement hops, SHA-256 hash links, holder continuity,
non-increasing credit amounts, circular par set-off (`loop_closed`) and endorsement velocity, with zero network calls.
"""
from __future__ import annotations

import datetime
import re
import secrets
import time

from .schnorr import derive_public_key, schnorr_sign, schnorr_verify
from .text import display_text, fail, js_num, sha256_hex

ENDORSE_PROTO = 'va' + 'lun-endorse/1'
ENDORSE_PROTOCOL = ENDORSE_PROTO
DEFAULT_NET = 'va' + 'lun-testnet-1'
ENDORSE_PURPOSES = ('relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute')
ENDORSE_ID_RE = re.compile(r'^vend_[0-9a-f]{16}\Z', re.ASCII)
ZERO_HASH = '0' * 64

_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_REF_RE = re.compile(r'^[A-Za-z0-9_./#:-]{2,120}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_PRINTABLE_RE = re.compile(r'^[\x21-\x7e]{1,256}\Z', re.ASCII)
_MAX_LIFETIME_MS = 90 * 86_400_000
_MAX_EPOCH_SECONDS = 8_640_000_000_000
_SAFE_INT_MAX = 9007199254740991
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _check_text(value, name: str = 'field') -> str:
    if not isinstance(value, str) or not _PRINTABLE_RE.match(value):
        raise ValueError('invalid ' + name)
    return value


def _check_int(value, name: str = 'amount', minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= _SAFE_INT_MAX:
        raise ValueError('invalid ' + name)
    return value


def _check_hex(value, size: int = 32) -> str:
    if not isinstance(value, str) or not re.match(r'^[0-9a-f]{%d}\Z' % (size * 2), value, re.ASCII):
        raise ValueError('invalid hex')
    return value


def parse_expiry_ms(value) -> int:
    if type(value) is int:
        secs = _check_int(value, 'expires_at', 1)
        if secs > _MAX_EPOCH_SECONDS:
            raise ValueError('invalid expires_at')
        return secs * 1000
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        raise ValueError('invalid expires_at')
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    try:
        dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError as e:
        raise ValueError('invalid expires_at') from e
    delta = dt - _EPOCH_UTC
    ms = (delta.days * 86400 + delta.seconds) * 1000 + (delta.microseconds // 1000)
    iso = dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)
    if iso != value and iso.replace('.000Z', 'Z') != value:
        raise ValueError('invalid expires_at')
    return ms


def statement(protocol: str, fields) -> str:
    return '\n'.join([protocol] + [str(v) for v in fields])


def _default_expiry(days: int = 30, now_ms=None) -> str:
    base_s = (time.time() if now_ms is None else now_ms / 1000.0) + days * 86400
    dt = datetime.datetime.fromtimestamp(base_s, tz=datetime.timezone.utc)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)


def _round_velocity(gross: int, face: int):
    if face <= 0:
        return 0
    hundredths = (gross * 100 + face // 2) // face
    return hundredths // 100 if hundredths % 100 == 0 else hundredths / 100


def _round_velocity_bps(gross: int, face: int) -> int:
    return (gross * 10000 + face // 2) // face if face > 0 else 0


def create_endorse_chain_id() -> str:
    return 'vend_' + secrets.token_hex(8)


def endorse_statement(hop) -> str:
    if not isinstance(hop, dict):
        raise ValueError('invalid hop')
    _check_text(hop.get('network'), 'network')
    if not isinstance(hop.get('chain_id'), str) or not ENDORSE_ID_RE.match(hop['chain_id']):
        raise ValueError('invalid chain_id')
    _check_int(hop.get('hop_index'), 'hop_index', 1)
    if hop['hop_index'] > 32:
        raise ValueError('invalid hop_index')
    _check_hex(hop.get('prev_hop_sha256'), 32)
    if hop['hop_index'] == 1 and hop['prev_hop_sha256'] != ZERO_HASH:
        raise ValueError('hop 1 prev_hop_sha256 must be zeros')
    if hop['hop_index'] > 1 and hop['prev_hop_sha256'] == ZERO_HASH:
        raise ValueError('hop >=2 requires prev_hop_sha256')
    if not isinstance(hop.get('origin_ref'), str) or not _REF_RE.match(hop['origin_ref']):
        raise ValueError('invalid origin_ref')
    if not isinstance(hop.get('endorser_handle'), str) or not _HANDLE_RE.match(hop['endorser_handle']):
        raise ValueError('invalid endorser_handle')
    if not isinstance(hop.get('endorser_pubkey'), str) or not _PUBKEY_RE.match(hop['endorser_pubkey']):
        raise ValueError('invalid endorser_pubkey')
    if (not isinstance(hop.get('endorsee_handle'), str) or not _HANDLE_RE.match(hop['endorsee_handle'])
            or hop['endorsee_handle'] == hop['endorser_handle']):
        raise ValueError('invalid endorsee_handle')
    _check_int(hop.get('amount_micro_credits'), 'amount_micro_credits', 1)
    if hop['amount_micro_credits'] > 1_000_000_000_000:
        raise ValueError('invalid amount_micro_credits')
    if hop.get('purpose') not in ENDORSE_PURPOSES:
        raise ValueError('invalid purpose')
    if not isinstance(hop.get('target_ref'), str) or not _REF_RE.match(hop['target_ref']):
        raise ValueError('invalid target_ref')
    if not isinstance(hop.get('expires_at'), str) or not _ISO_UTC_RE.match(hop['expires_at']):
        raise ValueError('invalid expires_at')
    parse_expiry_ms(hop['expires_at'])
    return statement(ENDORSE_PROTO, [
        hop['network'],
        hop['chain_id'],
        hop['hop_index'],
        hop['prev_hop_sha256'],
        hop['origin_ref'],
        hop['endorser_handle'],
        hop['endorser_pubkey'].lower(),
        hop['endorsee_handle'],
        hop['amount_micro_credits'],
        hop['purpose'],
        hop['target_ref'],
        hop['expires_at'],
    ])


def sign_endorsement_hop(fields: dict, secret_key, deterministic: bool = False) -> dict:
    endorser_pubkey = derive_public_key(secret_key)
    expires_days = 30 if fields.get('expires_days') is None else fields['expires_days']
    amt = 100_000 if fields.get('amount_micro_credits') is None else fields['amount_micro_credits']
    exp = _default_expiry(expires_days) if fields.get('expires_at') is None else fields['expires_at']
    hop = {
        'network': DEFAULT_NET if fields.get('network') is None else fields['network'],
        'chain_id': create_endorse_chain_id() if fields.get('chain_id') is None else fields['chain_id'],
        'hop_index': 1 if fields.get('hop_index') is None else fields['hop_index'],
        'prev_hop_sha256': ZERO_HASH if fields.get('prev_hop_sha256') is None else fields['prev_hop_sha256'],
        'origin_ref': fields.get('origin_ref'),
        'endorser_handle': fields.get('endorser_handle'),
        'endorser_pubkey': endorser_pubkey,
        'endorsee_handle': fields.get('endorsee_handle'),
        'amount_micro_credits': amt,
        'purpose': 'pay_peer' if fields.get('purpose') is None else fields['purpose'],
        'target_ref': fields.get('target_ref'),
        'expires_at': exp,
    }
    try:
        stmt = endorse_statement(hop)
    except ValueError as e:
        fail('invalid_field', str(e))
    out = dict(hop)
    out['signature'] = schnorr_sign(stmt, secret_key, deterministic=deterministic)
    return out


def verify_endorsement_hop(hop, *, public_key=None, now_ms=None) -> bool:
    try:
        if not isinstance(hop, dict):
            return False
        exp_raw = hop.get('expires_at')
        if not isinstance(exp_raw, str) or not _ISO_UTC_RE.match(exp_raw):
            return False
        exp_ms = parse_expiry_ms(exp_raw)
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if not isinstance(now, (int, float)) or isinstance(now, bool):
            return False
        if exp_ms <= now or exp_ms > now + _MAX_LIFETIME_MS:
            return False
        pk = hop.get('endorser_pubkey')
        sig = hop.get('signature')
        if public_key is not None and pk != public_key:
            return False
        if not isinstance(pk, str) or not _PUBKEY_RE.match(pk):
            return False
        if not isinstance(sig, str) or not _SIG_RE.match(sig):
            return False
        stmt = endorse_statement(hop)
        return schnorr_verify(sig, stmt, pk)
    except Exception:
        return False


def endorse_hop_digest(hop) -> str:
    try:
        stmt = endorse_statement(hop)
    except ValueError as e:
        fail('invalid_field', str(e))
    sig = hop.get('signature')
    if not isinstance(sig, str) or not _SIG_RE.match(sig):
        fail('invalid_field', 'invalid signature')
    return sha256_hex('%s\n%s' % (stmt, sig.lower()))


def extract_endorsement_hops(payload) -> list:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        if isinstance(payload.get('hops'), list):
            return payload['hops']
        if isinstance(payload.get('hop'), dict):
            return [payload['hop']]
        if isinstance(payload.get('chain'), dict) and isinstance(payload['chain'].get('hops'), list):
            return payload['chain']['hops']
        return [payload]
    return []


def verify_endorsement_chain(hops_input, *, now_ms=None) -> dict:
    hops = hops_input if isinstance(hops_input, list) else extract_endorsement_hops(hops_input)
    if not isinstance(hops, list) or not hops:
        return {'ok': False, 'reason': 'empty_chain', 'hop_count': 0,
                'velocity_multiplier': 0, 'velocity_bps': 0, 'loop_closed': False}
    if len(hops) > 32:
        return {'ok': False, 'reason': 'too_many_hops', 'hop_count': len(hops)}
    first = hops[0]
    if not isinstance(first, dict):
        return {'ok': False, 'reason': 'invalid_hop', 'hop_index': 1}
    parties = []
    handle_keys = {}
    signer_keys = set()
    prev_hash = ZERO_HASH
    prev_amount = None
    prev_endorsee = None
    network = first.get('network')
    origin_ref = first.get('origin_ref')
    chain_id = first.get('chain_id')
    total_volume = 0
    now = int(time.time() * 1000) if now_ms is None else now_ms

    for i, h in enumerate(hops):
        if not isinstance(h, dict):
            return {'ok': False, 'reason': 'invalid_hop', 'hop_index': i + 1}
        if h.get('network') != network:
            return {'ok': False, 'reason': 'network_mismatch', 'hop_index': i + 1}
        if h.get('chain_id') != chain_id:
            return {'ok': False, 'reason': 'chain_id_mismatch', 'hop_index': i + 1}
        if h.get('hop_index') != i + 1:
            return {'ok': False, 'reason': 'non_sequential_hop', 'hop_index': i + 1}
        if h.get('prev_hop_sha256') != prev_hash:
            return {'ok': False, 'reason': 'broken_prev_hash', 'hop_index': i + 1}
        if h.get('origin_ref') != origin_ref:
            return {'ok': False, 'reason': 'origin_mismatch', 'hop_index': i + 1}
        if prev_endorsee is not None and h.get('endorser_handle') != prev_endorsee:
            return {'ok': False, 'reason': 'wrong_holder', 'hop_index': i + 1}
        amt = h.get('amount_micro_credits')
        if prev_amount is not None and isinstance(amt, int) and not isinstance(amt, bool) and amt > prev_amount:
            return {'ok': False, 'reason': 'amount_inflation', 'hop_index': i + 1}
        if not verify_endorsement_hop(h, now_ms=now):
            return {'ok': False, 'reason': 'invalid_signature_or_expired', 'hop_index': i + 1}
        eh, epk = h['endorser_handle'], h['endorser_pubkey']
        if eh in handle_keys and handle_keys[eh] != epk:
            return {'ok': False, 'reason': 'key_mismatch', 'hop_index': i + 1}
        handle_keys[eh] = epk
        signer_keys.add(epk)
        if i == 0:
            parties.append(eh)
        parties.append(h['endorsee_handle'])
        prev_hash = endorse_hop_digest(h)
        prev_amount = h['amount_micro_credits']
        prev_endorsee = h['endorsee_handle']
        total_volume += h['amount_micro_credits']

    face = first['amount_micro_credits']
    capped_total = min(total_volume, _SAFE_INT_MAX)
    return {
        'ok': True,
        'protocol': ENDORSE_PROTO,
        'chain_id': chain_id,
        'origin_ref': origin_ref,
        'hop_count': len(hops),
        'parties': parties,
        'current_holder': prev_endorsee,
        'face_micro_credits': face,
        'current_micro_credits': prev_amount,
        'total_endorsed_micro_credits': capped_total,
        'total_endorsed_micro_credits_str': str(total_volume),
        'velocity_multiplier': _round_velocity(total_volume, face),
        'velocity_bps': _round_velocity_bps(total_volume, face),
        'distinct_holders_velocity': len(signer_keys),
        'loop_closed': len(set(parties)) < len(parties),
        'chain_sha256': prev_hash,
    }


def format_endorse_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        at = ' at hop #%d' % res['hop_index'] if type(res.get('hop_index')) is int else ''
        return 'GitBills bill verification: invalid (%s%s)' % (display_text(res.get('reason') or 'unknown', 60), at)
    parties = res.get('parties') if isinstance(res.get('parties'), list) else []
    route = ' -> '.join('@%s' % display_text(p, 24) for p in parties)
    loop_note = ('loop closed (par set-off)' if res.get('loop_closed')
                 else 'current holder @%s' % display_text(res.get('current_holder'), 24))
    vel = js_num(res['velocity_multiplier'])
    tot, face = res['total_endorsed_micro_credits'], res['face_micro_credits']
    return '\n'.join([
        'GitBills bill verification: valid (%s, %s, %d hop(s))' % (res['protocol'], res['chain_id'], res['hop_count']),
        '  Route:    %s' % route,
        '  Velocity: %sx (%d / %d micro-credits); %s' % (vel, tot, face, loop_note),
        '  Chain ID: %s (sha256 %s)' % (res['chain_id'], res['chain_sha256']),
    ])
