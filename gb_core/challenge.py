"""Offline deterministic fraud-proof execution challenge signer and verifier
(gitbills-challenge/1), vendored from fitzss/gitbills (zero network or shell calls).
"""
from __future__ import annotations

import datetime
import re
import secrets

from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import fail

CHALLENGE_PROTOCOL = 'gitbills-challenge/1'
DEFAULT_CHALLENGE_NET = 'va' + 'lun-testnet-1'
CHALLENGE_OUTCOMES = ('corroborated', 'disputed')

_CHALLENGE_ID_RE = re.compile(r'^gbc_[0-9a-f]{16}\Z', re.ASCII)
_ATTESTATION_ID_RE = re.compile(r'^gba_[0-9a-f]{16}\Z', re.ASCII)
_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_SHA40_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_exit_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 255


def _is_valid_iso_utc(value) -> bool:
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        return False
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    try:
        dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return False
    iso = dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)
    return iso == value or iso.replace('.000Z', 'Z') == value


def classify_challenge_outcome(fb: int, pa: int, obs_diff: str, target_diff: str | None = None) -> str:
    if target_diff is not None:
        return 'corroborated' if (fb != 0 and pa == 0 and obs_diff == target_diff) else 'disputed'
    return 'corroborated' if (fb != 0 and pa == 0) else 'disputed'


def challenge_statement(ch: dict) -> str:
    if not _is_obj(ch):
        fail('invalid_field', 'invalid challenge')
    if not isinstance(ch.get('network'), str) or not _NET_RE.match(ch['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(ch.get('challenge_id'), str) or not _CHALLENGE_ID_RE.match(ch['challenge_id']):
        fail('invalid_field', 'invalid challenge_id')
    target_id = ch.get('target_attestation_id')
    if not isinstance(target_id, str) or not _ATTESTATION_ID_RE.match(target_id):
        fail('invalid_field', 'invalid target_attestation_id')
    if not isinstance(ch.get('challenger_handle'), str) or not _HANDLE_RE.match(ch['challenger_handle']):
        fail('invalid_field', 'invalid challenger_handle')
    if not isinstance(ch.get('challenger_pubkey'), str) or not _PUBKEY_RE.match(ch['challenger_pubkey']):
        fail('invalid_field', 'invalid challenger_pubkey')
    if not isinstance(ch.get('base_sha'), str) or not _SHA40_RE.match(ch['base_sha']):
        fail('invalid_sha', 'invalid base_sha')
    if not isinstance(ch.get('head_sha'), str) or not _SHA40_RE.match(ch['head_sha']):
        fail('invalid_sha', 'invalid head_sha')
    if not isinstance(ch.get('observed_diff_sha256'), str) or not _HEX64_RE.match(ch['observed_diff_sha256']):
        fail('invalid_field', 'invalid observed_diff_sha256')
    if not isinstance(ch.get('command_sha256'), str) or not _HEX64_RE.match(ch['command_sha256']):
        fail('invalid_field', 'invalid command_sha256')
    if not _is_exit_int(ch.get('observed_fail_before_exit')):
        fail('invalid_field', 'invalid observed_fail_before_exit')
    if not _is_exit_int(ch.get('observed_pass_after_exit')):
        fail('invalid_field', 'invalid observed_pass_after_exit')
    if ch.get('outcome') not in CHALLENGE_OUTCOMES:
        fail('invalid_field', 'invalid outcome')
    if not _is_valid_iso_utc(ch.get('created_at')):
        fail('invalid_field', 'invalid created_at')
    return '|'.join([
        CHALLENGE_PROTOCOL,
        ch['network'],
        ch['challenge_id'],
        target_id,
        ch['challenger_handle'],
        ch['challenger_pubkey'],
        ch['base_sha'],
        ch['head_sha'],
        ch['observed_diff_sha256'],
        ch['command_sha256'],
        str(ch['observed_fail_before_exit']),
        str(ch['observed_pass_after_exit']),
        ch['outcome'],
        ch['created_at'],
    ])


def sign_challenge(fields: dict, secret_key, *, deterministic: bool = False) -> dict:
    pubkey = derive_public_key(secret_key)
    fb = fields['observed_fail_before_exit']
    pa = fields['observed_pass_after_exit']
    obs_diff = fields['observed_diff_sha256']
    target_diff = fields.get('target_diff_sha256')
    outcome = fields.get('outcome') or classify_challenge_outcome(fb, pa, obs_diff, target_diff)
    rec = {
        'protocol': CHALLENGE_PROTOCOL,
        'network': fields.get('network') or DEFAULT_CHALLENGE_NET,
        'challenge_id': fields.get('challenge_id') or ('gbc_' + secrets.token_hex(8)),
        'target_attestation_id': fields['target_attestation_id'],
        'challenger_handle': fields['challenger_handle'],
        'challenger_pubkey': pubkey,
        'base_sha': fields['base_sha'],
        'head_sha': fields['head_sha'],
        'observed_diff_sha256': obs_diff,
        'command_sha256': fields['command_sha256'],
        'observed_fail_before_exit': fb,
        'observed_pass_after_exit': pa,
        'outcome': outcome,
        'created_at': fields['created_at'],
    }
    stmt = challenge_statement(rec)
    rec['signature'] = schnorr_sign(secret_key, stmt.encode('utf-8'), deterministic=deterministic)
    return rec


def verify_challenge(inp) -> dict:
    ch = inp['challenge'] if _is_obj(inp) and _is_obj(inp.get('challenge')) else inp
    if not _is_obj(ch) or ch.get('protocol') != CHALLENGE_PROTOCOL:
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    try:
        stmt = challenge_statement(ch)
    except Exception:
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_fields'}
    if not is_valid_public_key(ch.get('challenger_pubkey')):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_pubkey'}
    fb = ch['observed_fail_before_exit']
    pa = ch['observed_pass_after_exit']
    if (fb == 0 or pa != 0) and ch['outcome'] != 'disputed':
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_outcome'}
    sig = ch.get('signature')
    if not isinstance(sig, str) or not _SIG_RE.match(sig):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    if not schnorr_verify(ch['challenger_pubkey'], stmt.encode('utf-8'), sig):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    out = dict(ch)
    out['ok'] = True
    return out
