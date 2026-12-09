"""Offline cryptographic verifier for diff-bound execution attestations (gitbills-attestation/1) and portable
Git commit trailers (GitBills-Attestation: <base64url>), vendored from fitzss/gitbills (zero network calls).
"""
from __future__ import annotations

import base64
import datetime
import json
import re
import secrets
import time

from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import fail, js_trim, sha256_hex

ATTESTATION_PROTOCOL = 'gitbills-attestation/1'
ATTESTATION_ID_RE = re.compile(r'^gba_[0-9a-f]{16}\Z', re.ASCII)
DEFAULT_ATTEST_NET = 'va' + 'lun-testnet-1'
RISK_GRADES = ('A', 'B', 'C', 'D', 'F')

_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_SHA40_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_REPO_RE = re.compile(r'^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}\Z', re.ASCII)
_CMD_RE = re.compile(r'^[\x20-\x7e]{1,500}\Z', re.ASCII)
_PATH_RE = re.compile(r'^[\x20-\x7e]{1,512}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_TRAILER_RE = re.compile(r'(?m)^[ \t]*GitBills-Attestation:[ \t]*([A-Za-z0-9_-]{40,16384})[ \t]*$')

_MAX_PR_NUMBER = 10_000_000
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_safe_int(v, minimum: int, maximum: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimum <= v <= maximum


def _is_valid_repo(value) -> bool:
    if not isinstance(value, str) or not _REPO_RE.match(value):
        return False
    owner, name = value.split('/')
    return owner not in ('.', '..') and name not in ('.', '..')


def _parse_iso_utc_ms(value) -> int:
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        raise ValueError('invalid created_at')
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    delta = dt - _EPOCH_UTC
    ms = (delta.days * 86400 + delta.seconds) * 1000 + (delta.microseconds // 1000)
    iso = dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)
    if iso != value and iso.replace('.000Z', 'Z') != value:
        raise ValueError('invalid created_at')
    return ms


def _now_iso_utc(now_ms=None) -> str:
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    dt = _EPOCH_UTC + datetime.timedelta(milliseconds=ms)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)


def create_attestation_id() -> str:
    return 'gba_' + secrets.token_hex(8)


def compute_test_files_sha256(test_files) -> str:
    if not isinstance(test_files, list) or not 1 <= len(test_files) <= 64:
        fail('invalid_field', 'test_files must be 1 to 64 relative file paths')
    cleaned = []
    for p in test_files:
        if not isinstance(p, str) or not _PATH_RE.match(p) or p != js_trim(p):
            fail('invalid_field', 'invalid test_files entry')
        cleaned.append(p)
    return sha256_hex('\n'.join(sorted(cleaned)))


def compute_command_sha256(test_command: str) -> str:
    if not isinstance(test_command, str) or not _CMD_RE.match(test_command) or test_command != js_trim(test_command):
        fail('invalid_field', 'test_command must be 1 to 500 printable ASCII characters')
    return sha256_hex(test_command)


def attestation_statement(att: dict) -> str:
    if not _is_obj(att):
        fail('invalid_field', 'invalid attestation')
    repo_val = att.get('repo')
    repo_line = '-' if repo_val is None else str(repo_val).lower()
    return '\n'.join([
        ATTESTATION_PROTOCOL,
        str(att['network']),
        str(att['attestation_id']),
        str(att['attester_handle']),
        str(att['attester_pubkey']).lower(),
        repo_line,
        str(att['pr_number']),
        str(att['base_sha']).lower(),
        str(att['head_sha']).lower(),
        str(att['diff_sha256']).lower(),
        str(att['test_files_sha256']).lower(),
        str(att['command_sha256']).lower(),
        str(att['fail_before_exit']),
        str(att['pass_after_exit']),
        str(att['risk_grade']),
        str(att['created_at']),
    ])


def sign_attestation(fields: dict, secret_key=None, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'sign_attestation requires a fields object')
    sk = secret_key if secret_key is not None else fields.get('secret_key')
    attester_pubkey = derive_public_key(sk)
    if fields.get('attester_pubkey') is not None and fields.get('attester_pubkey') != attester_pubkey:
        fail('invalid_field', 'attester_pubkey does not match secret_key')
    attestation_id = fields.get('attestation_id') or create_attestation_id()
    if not isinstance(attestation_id, str) or not ATTESTATION_ID_RE.match(attestation_id):
        fail('invalid_field', 'attestation_id must match gba_<16 lowercase hex>')
    network = fields.get('network') or DEFAULT_ATTEST_NET
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'invalid network')
    handle = fields.get('attester_handle')
    if not isinstance(handle, str) or not _HANDLE_RE.match(handle):
        fail('invalid_field', 'invalid attester_handle')
    repo = fields.get('repo')
    if repo is not None and not _is_valid_repo(repo):
        fail('invalid_repo', 'invalid repo')
    pr_number = 0 if fields.get('pr_number') is None else fields.get('pr_number')
    if not _is_safe_int(pr_number, 0, _MAX_PR_NUMBER):
        fail('invalid_field', 'pr_number must be 0 to 10000000')
    base_sha = str(fields.get('base_sha') or '').lower()
    head_sha = str(fields.get('head_sha') or '').lower()
    if not _SHA40_RE.match(base_sha) or not _SHA40_RE.match(head_sha):
        fail('invalid_sha', 'base_sha and head_sha must be 40 lowercase hex characters')
    diff_sha256 = str(fields.get('diff_sha256') or '').lower()
    if not _HEX64_RE.match(diff_sha256):
        fail('invalid_field', 'diff_sha256 must be 64 lowercase hex characters')
    test_files = list(fields.get('test_files') or [])
    test_files_sha256 = compute_test_files_sha256(test_files)
    test_command = js_trim(fields.get('test_command') or '')
    command_sha256 = compute_command_sha256(test_command)
    fail_before_exit = fields.get('fail_before_exit')
    pass_after_exit = fields.get('pass_after_exit')
    if not _is_safe_int(fail_before_exit, 1, 255):
        fail('invalid_field', 'fail_before_exit must be 1 to 255')
    if not _is_safe_int(pass_after_exit, 0, 0):
        fail('invalid_field', 'pass_after_exit must be 0')
    risk_grade = fields.get('risk_grade') or 'A'
    if risk_grade not in RISK_GRADES:
        fail('invalid_field', 'invalid risk_grade')
    created_at = fields.get('created_at') or _now_iso_utc()
    try:
        _parse_iso_utc_ms(created_at)
    except ValueError:
        fail('invalid_field', 'invalid created_at')
    draft = {
        'protocol': ATTESTATION_PROTOCOL,
        'network': network,
        'attestation_id': attestation_id,
        'attester_handle': handle,
        'attester_pubkey': attester_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'base_sha': base_sha,
        'head_sha': head_sha,
        'diff_sha256': diff_sha256,
        'test_files': test_files,
        'test_files_sha256': test_files_sha256,
        'test_command': test_command,
        'command_sha256': command_sha256,
        'fail_before_exit': fail_before_exit,
        'pass_after_exit': pass_after_exit,
        'risk_grade': risk_grade,
        'created_at': created_at,
    }
    out = dict(draft)
    out['signature'] = schnorr_sign(attestation_statement(draft), sk, deterministic=deterministic)
    return out


def format_attestation_trailer(att: dict) -> str:
    raw = json.dumps(att, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    b64 = base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')
    head12 = str(att.get('head_sha', ''))[:12]
    diff12 = str(att.get('diff_sha256', ''))[:12]
    pub10 = str(att.get('attester_pubkey', ''))[:10]
    handle = str(att.get('attester_handle', ''))
    return (
        'GitBills-Proof: %s PROVEN head=%s diff=%s by=@%s (%s)\n'
        'GitBills-Attestation: %s' % (ATTESTATION_PROTOCOL, head12, diff12, handle, pub10, b64)
    )


def parse_attestation_trailer(text: str):
    if not isinstance(text, str):
        return None
    matches = _TRAILER_RE.findall(text)
    if not matches:
        return None
    token = matches[-1]
    pad = '=' * ((4 - len(token) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode((token + pad).encode('ascii')).decode('utf-8')
        obj = json.loads(decoded)
    except Exception:
        return None
    return obj if _is_obj(obj) else None


def verify_attestation(inp) -> dict:
    if isinstance(inp, str):
        parsed = parse_attestation_trailer(inp)
        if parsed is None:
            try:
                parsed = json.loads(inp)
            except Exception:
                return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False,
                        'reason': 'invalid_attestation'}
        inp = parsed
    a = (inp['attestation'] if _is_obj(inp) and inp.get('protocol') != ATTESTATION_PROTOCOL
         and _is_obj(inp.get('attestation')) else inp)
    if not _is_obj(a):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_attestation'}
    if a.get('protocol') != ATTESTATION_PROTOCOL:
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(a.get('network'), str) or not _NET_RE.match(a['network']):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(a.get('attestation_id'), str) or not ATTESTATION_ID_RE.match(a['attestation_id']):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False,
                'reason': 'invalid_attestation_id'}
    if not isinstance(a.get('attester_handle'), str) or not _HANDLE_RE.match(a['attester_handle']):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False,
                'reason': 'invalid_attester_handle'}
    if (not isinstance(a.get('attester_pubkey'), str) or not _PUBKEY_RE.match(a['attester_pubkey'])
            or not is_valid_public_key(a['attester_pubkey'])):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False,
                'reason': 'invalid_attester_pubkey'}
    repo = a.get('repo')
    if repo is not None and not _is_valid_repo(repo):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(a.get('pr_number'), 0, _MAX_PR_NUMBER):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_pr_number'}
    if not isinstance(a.get('base_sha'), str) or not _SHA40_RE.match(a['base_sha']):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_base_sha'}
    if not isinstance(a.get('head_sha'), str) or not _SHA40_RE.match(a['head_sha']):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_head_sha'}
    if not isinstance(a.get('diff_sha256'), str) or not _HEX64_RE.match(a['diff_sha256']):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_diff_sha256'}
    try:
        expected_tf_sha = compute_test_files_sha256(a.get('test_files'))
    except Exception:
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_test_files'}
    if not isinstance(a.get('test_files_sha256'), str) or a['test_files_sha256'] != expected_tf_sha:
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False,
                'reason': 'test_files_sha256_mismatch'}
    try:
        expected_cmd_sha = compute_command_sha256(a.get('test_command'))
    except Exception:
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_test_command'}
    if not isinstance(a.get('command_sha256'), str) or a['command_sha256'] != expected_cmd_sha:
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False,
                'reason': 'command_sha256_mismatch'}
    if not _is_safe_int(a.get('fail_before_exit'), 1, 255):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False,
                'reason': 'invalid_fail_before_exit'}
    if not _is_safe_int(a.get('pass_after_exit'), 0, 0):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False,
                'reason': 'invalid_pass_after_exit'}
    if a.get('risk_grade') not in RISK_GRADES:
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_risk_grade'}
    try:
        _parse_iso_utc_ms(a.get('created_at'))
    except ValueError:
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_created_at'}
    if not isinstance(a.get('signature'), str) or not _SIG_RE.match(a['signature']):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_signature'}
    if not schnorr_verify(a['signature'], attestation_statement(a), a['attester_pubkey']):
        return {'protocol': ATTESTATION_PROTOCOL, 'kind': 'attestation', 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': ATTESTATION_PROTOCOL,
        'kind': 'attestation',
        'ok': True,
        'attestation_id': a['attestation_id'],
        'network': a['network'],
        'attester_handle': a['attester_handle'],
        'attester_pubkey': a['attester_pubkey'],
        'repo': None if repo is None else repo.lower(),
        'pr_number': a['pr_number'],
        'base_sha': a['base_sha'],
        'head_sha': a['head_sha'],
        'diff_sha256': a['diff_sha256'],
        'test_files': list(a['test_files']),
        'test_files_sha256': a['test_files_sha256'],
        'test_command': a['test_command'],
        'command_sha256': a['command_sha256'],
        'fail_before_exit': a['fail_before_exit'],
        'pass_after_exit': a['pass_after_exit'],
        'risk_grade': a['risk_grade'],
        'created_at': a['created_at'],
    }
