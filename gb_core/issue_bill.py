"""Offline cryptographic verifier for atomic issue-to-merge GitBills (gitbills-bill/1, gitbills-bill-post/1,
gitbills-bill-claim/1), vendored from fitzss/gitbills python/gitbills/bill.py (zero network calls).
"""
from __future__ import annotations

import datetime
import re
import secrets
import time

from .bill import ZERO_HASH
from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import fail, js_trim
from .vouch import clean_sha

BILL_PROTOCOL = 'gitbills-bill/1'
BILL_POST_STATEMENT_PROTOCOL = 'gitbills-bill-post/1'
BILL_CLAIM_PROTOCOL = 'gitbills-bill-claim/1'
BILL_BACKING_TIERS = ('credit', 'portable_cover', 'pow_htlc')
BILL_ID_RE = re.compile(r'^gbb_[0-9a-f]{16}\Z', re.ASCII)
DEFAULT_ISSUE_NET = 'va' + 'lun-testnet-1'

_BILL_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_HEX64_ANY_RE = re.compile(r'^[0-9a-fA-F]{64}\Z', re.ASCII)
_SHA40_LOWER_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_BILL_REPO_RE = re.compile(r'^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}\Z', re.ASCII)
_BILL_TITLE_RE = re.compile(r'^[\x20-\x7e]{1,140}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_REPO_URL_RE = re.compile(
    r'^https://(?:www\.)?(?:github|gitbills)\.com/([^/?#\x00-\x20\x7f]+)/([^/?#\x00-\x20\x7f]+?)(?:\.git)?/?\Z',
    re.I | re.ASCII,
)

_MAX_ISSUE_NUMBER = 10_000_000
_MAX_AMOUNT_UNITS = 1_000_000_000_000
_MAX_LIFETIME_MS = 90 * 86_400_000
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_safe_int(v, minimum: int, maximum: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimum <= v <= maximum


def _first_not_none(*vals):
    for v in vals:
        if v is not None:
            return v
    return None


def _now_iso_utc(now_ms=None) -> str:
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    dt = _EPOCH_UTC + datetime.timedelta(milliseconds=ms)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)


def create_bill_id() -> str:
    return 'gbb_' + secrets.token_hex(8)


def is_valid_bill_repo(value) -> bool:
    if not isinstance(value, str) or not _BILL_REPO_RE.match(value):
        return False
    owner, name = value.split('/')
    return owner not in ('.', '..') and name not in ('.', '..')


def clean_bill_repo(value) -> str:
    s = js_trim(value) if isinstance(value, str) else ''
    url = _REPO_URL_RE.match(s)
    if url:
        s = '%s/%s' % (url.group(1), url.group(2))
    if not is_valid_bill_repo(s):
        fail('invalid_repo', 'Not a repository: use OWNER/REPO (letters, digits, ., _ and -).')
    return s


def _is_valid_bill_title(value) -> bool:
    return isinstance(value, str) and value == js_trim(value) and bool(_BILL_TITLE_RE.match(value))


def _parse_iso_utc_ms(value, name: str = 'timestamp') -> int:
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        raise ValueError('invalid ' + name)
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    try:
        dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError as e:
        raise ValueError('invalid ' + name) from e
    delta = dt - _EPOCH_UTC
    ms = (delta.days * 86400 + delta.seconds) * 1000 + (delta.microseconds // 1000)
    iso = dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)
    if iso != value and iso.replace('.000Z', 'Z') != value:
        raise ValueError('invalid ' + name)
    return ms


def _is_valid_iso_utc(value) -> bool:
    try:
        _parse_iso_utc_ms(value)
        return True
    except ValueError:
        return False


def bill_post_statement(bill) -> str:
    if not _is_obj(bill):
        fail('invalid_field', 'invalid bill')
    if not isinstance(bill.get('network'), str) or not _BILL_NET_RE.match(bill['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(bill.get('bill_id'), str) or not BILL_ID_RE.match(bill['bill_id']):
        fail('invalid_field', 'invalid bill_id')
    if not isinstance(bill.get('issuer_handle'), str) or not _HANDLE_RE.match(bill['issuer_handle']):
        fail('invalid_field', 'invalid issuer_handle')
    if not isinstance(bill.get('issuer_pubkey'), str) or not _PUBKEY_RE.match(bill['issuer_pubkey']):
        fail('invalid_field', 'invalid issuer_pubkey')
    if not is_valid_bill_repo(bill.get('repo')):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(bill.get('issue_number'), 1, _MAX_ISSUE_NUMBER):
        fail('invalid_field', 'invalid issue_number')
    if not _is_safe_int(bill.get('amount_units'), 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'invalid amount_units')
    if bill.get('backing_tier') not in BILL_BACKING_TIERS:
        fail('invalid_field', 'invalid backing_tier')
    if not isinstance(bill.get('payment_hash'), str) or not _HEX64_RE.match(bill['payment_hash']):
        fail('invalid_field', 'invalid payment_hash')
    if bill['backing_tier'] == 'pow_htlc' and bill['payment_hash'] == ZERO_HASH:
        fail('invalid_field', 'pow_htlc requires a non-zero payment_hash')
    if not _is_valid_bill_title(bill.get('title')):
        fail('invalid_field', 'invalid title')
    try:
        created_ms = _parse_iso_utc_ms(bill.get('created_at'), 'created_at')
        exp_ms = _parse_iso_utc_ms(bill.get('expires_at'), 'expires_at')
    except ValueError as e:
        fail('invalid_field', str(e))
    if exp_ms <= created_ms or exp_ms - created_ms > _MAX_LIFETIME_MS:
        fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead')
    return '\n'.join([
        BILL_POST_STATEMENT_PROTOCOL,
        bill['network'],
        bill['bill_id'],
        bill['issuer_handle'],
        bill['issuer_pubkey'].lower(),
        bill['repo'].lower(),
        str(bill['issue_number']),
        str(bill['amount_units']),
        bill['backing_tier'],
        bill['payment_hash'].lower(),
        bill['title'],
        bill['created_at'],
        bill['expires_at'],
    ])


def sign_bill_post(fields: dict, secret_key=None, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'sign_bill_post requires a fields object')
    sk = _first_not_none(secret_key, fields.get('secret_key'), fields.get('secretKey'))
    issuer_pubkey = derive_public_key(sk)
    if fields.get('issuer_pubkey') is not None and fields.get('issuer_pubkey') != issuer_pubkey:
        fail('invalid_field', 'issuer_pubkey does not match secret_key')
    bill_id = _first_not_none(fields.get('bill_id'), fields.get('billId'), create_bill_id())
    if not isinstance(bill_id, str) or not BILL_ID_RE.match(bill_id):
        fail('invalid_field', 'bill_id must match gbb_<16 lowercase hex>')
    network = _first_not_none(fields.get('network'), DEFAULT_ISSUE_NET)
    if not isinstance(network, str) or not _BILL_NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    issuer_handle = _first_not_none(fields.get('issuer_handle'), fields.get('issuerHandle'))
    if not isinstance(issuer_handle, str) or not _HANDLE_RE.match(issuer_handle):
        fail('invalid_field', 'invalid issuer_handle')
    repo = clean_bill_repo(fields.get('repo'))
    issue_number = _first_not_none(fields.get('issue_number'), fields.get('issueNumber'))
    if not _is_safe_int(issue_number, 1, _MAX_ISSUE_NUMBER):
        fail('invalid_field', 'issue_number must be a whole number from 1 to 10000000')
    amount_units = _first_not_none(fields.get('amount_units'), fields.get('amountUnits'), 100_000)
    if not _is_safe_int(amount_units, 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'amount_units must be a whole number from 1 to 1000000000000')
    backing_tier = _first_not_none(fields.get('backing_tier'), fields.get('backingTier'), 'credit')
    if backing_tier not in BILL_BACKING_TIERS:
        fail('invalid_field', 'invalid backing_tier')
    raw_pay_hash = _first_not_none(fields.get('payment_hash'), fields.get('paymentHash'))
    payment_hash = ZERO_HASH
    if raw_pay_hash is not None:
        trimmed = js_trim(raw_pay_hash) if isinstance(raw_pay_hash, str) else ''
        if not _HEX64_ANY_RE.match(trimmed):
            fail('invalid_field', 'payment_hash must be 64 hex characters')
        payment_hash = trimmed.lower()
    if backing_tier == 'pow_htlc' and payment_hash == ZERO_HASH:
        fail('invalid_field', 'pow_htlc backing_tier requires a non-zero 64-hex payment_hash')
    raw_title = 'Fix %s#%d' % (repo, issue_number) if fields.get('title') is None else fields.get('title')
    title = js_trim(raw_title) if isinstance(raw_title, str) else ''
    if not _is_valid_bill_title(title):
        fail('invalid_field', 'title must be 1 to 140 single-line printable ASCII characters')
    expires_days = _first_not_none(fields.get('expires_days'), fields.get('expiresDays'), 30)
    if not _is_safe_int(expires_days, 1, 90):
        fail('invalid_field', 'expires_days must be a whole number from 1 to 90')
    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    try:
        created_ms = _parse_iso_utc_ms(created_at, 'created_at')
    except ValueError:
        fail('invalid_field', 'invalid created_at')
    expires_at = _first_not_none(fields.get('expires_at'), fields.get('expiresAt'),
                                 _now_iso_utc(created_ms + expires_days * 86_400_000))
    try:
        exp_ms = _parse_iso_utc_ms(expires_at, 'expires_at')
    except ValueError:
        fail('invalid_field', 'invalid expires_at')
    if exp_ms <= created_ms or exp_ms - created_ms > _MAX_LIFETIME_MS:
        fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead')
    draft = {
        'protocol': BILL_PROTOCOL,
        'network': network,
        'bill_id': bill_id,
        'issuer_handle': issuer_handle,
        'issuer_pubkey': issuer_pubkey,
        'repo': repo,
        'issue_number': issue_number,
        'amount_units': amount_units,
        'backing_tier': backing_tier,
        'payment_hash': payment_hash,
        'title': title,
        'created_at': created_at,
        'expires_at': expires_at,
    }
    out = dict(draft)
    out['signature'] = schnorr_sign(bill_post_statement(draft), sk, deterministic=deterministic)
    return out


def verify_bill_post(inp, *, now_ms=None) -> dict:
    b = inp['bill'] if _is_obj(inp) and inp.get('protocol') != BILL_PROTOCOL and _is_obj(inp.get('bill')) else inp
    if not _is_obj(b):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_bill'}
    if b.get('protocol') != BILL_PROTOCOL:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(b.get('network'), str) or not _BILL_NET_RE.match(b['network']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(b.get('bill_id'), str) or not BILL_ID_RE.match(b['bill_id']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_bill_id'}
    if not isinstance(b.get('issuer_handle'), str) or not _HANDLE_RE.match(b['issuer_handle']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_issuer_handle'}
    if (not isinstance(b.get('issuer_pubkey'), str) or not _PUBKEY_RE.match(b['issuer_pubkey'])
            or not is_valid_public_key(b['issuer_pubkey'])):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_issuer_pubkey'}
    if not is_valid_bill_repo(b.get('repo')):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(b.get('issue_number'), 1, _MAX_ISSUE_NUMBER):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_issue_number'}
    if not _is_safe_int(b.get('amount_units'), 1, _MAX_AMOUNT_UNITS):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_amount_units'}
    if b.get('backing_tier') not in BILL_BACKING_TIERS:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_backing_tier'}
    if (not isinstance(b.get('payment_hash'), str) or not _HEX64_RE.match(b['payment_hash'])
            or (b['backing_tier'] == 'pow_htlc' and b['payment_hash'] == ZERO_HASH)):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_payment_hash'}
    if not _is_valid_bill_title(b.get('title')):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_title'}
    try:
        created_ms = _parse_iso_utc_ms(b.get('created_at'), 'created_at')
    except ValueError:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_created_at'}
    try:
        exp_ms = _parse_iso_utc_ms(b.get('expires_at'), 'expires_at')
    except ValueError:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_expires_at'}
    if exp_ms <= created_ms or exp_ms - created_ms > _MAX_LIFETIME_MS:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_expires_at'}
    if now_ms is not None:
        if isinstance(now_ms, bool) or not isinstance(now_ms, (int, float)) or exp_ms <= now_ms:
            return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'bill_expired'}
    if not isinstance(b.get('signature'), str) or not _SIG_RE.match(b['signature']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_signature'}
    if not schnorr_verify(b['signature'], bill_post_statement(b), b['issuer_pubkey']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': BILL_PROTOCOL,
        'kind': 'bill',
        'ok': True,
        'bill_id': b['bill_id'],
        'network': b['network'],
        'repo': b['repo'].lower(),
        'issue_number': b['issue_number'],
        'amount_units': b['amount_units'],
        'backing_tier': b['backing_tier'],
        'payment_hash': b['payment_hash'],
        'title': b['title'],
        'issuer_handle': b['issuer_handle'],
        'issuer_pubkey': b['issuer_pubkey'],
        'created_at': b['created_at'],
        'expires_at': b['expires_at'],
    }


def bill_claim_statement(claim) -> str:
    if not _is_obj(claim):
        fail('invalid_field', 'invalid claim')
    if not isinstance(claim.get('network'), str) or not _BILL_NET_RE.match(claim['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(claim.get('bill_id'), str) or not BILL_ID_RE.match(claim['bill_id']):
        fail('invalid_field', 'invalid bill_id')
    if not isinstance(claim.get('claimant_handle'), str) or not _HANDLE_RE.match(claim['claimant_handle']):
        fail('invalid_field', 'invalid claimant_handle')
    if not isinstance(claim.get('claimant_pubkey'), str) or not _PUBKEY_RE.match(claim['claimant_pubkey']):
        fail('invalid_field', 'invalid claimant_pubkey')
    if not is_valid_bill_repo(claim.get('repo')):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(claim.get('pr_number'), 1, _MAX_ISSUE_NUMBER):
        fail('invalid_field', 'invalid pr_number')
    if not isinstance(claim.get('merge_commit_sha'), str) or not _SHA40_LOWER_RE.match(claim['merge_commit_sha']):
        fail('invalid_sha', 'invalid merge_commit_sha')
    try:
        _parse_iso_utc_ms(claim.get('claimed_at'), 'claimed_at')
    except ValueError as e:
        fail('invalid_field', str(e))
    return '\n'.join([
        BILL_CLAIM_PROTOCOL,
        claim['network'],
        claim['bill_id'],
        claim['claimant_handle'],
        claim['claimant_pubkey'].lower(),
        claim['repo'].lower(),
        str(claim['pr_number']),
        claim['merge_commit_sha'].lower(),
        claim['claimed_at'],
    ])


def sign_bill_claim(fields: dict, secret_key=None, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'sign_bill_claim requires a fields object')
    sk = _first_not_none(secret_key, fields.get('secret_key'), fields.get('secretKey'))
    claimant_pubkey = derive_public_key(sk)
    if fields.get('claimant_pubkey') is not None and fields.get('claimant_pubkey') != claimant_pubkey:
        fail('invalid_field', 'claimant_pubkey does not match secret_key')
    bill_id = _first_not_none(fields.get('bill_id'), fields.get('billId'))
    if not isinstance(bill_id, str) or not BILL_ID_RE.match(bill_id):
        fail('invalid_field', 'bill_id must match gbb_<16 lowercase hex>')
    network = _first_not_none(fields.get('network'), DEFAULT_ISSUE_NET)
    if not isinstance(network, str) or not _BILL_NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    claimant_handle = _first_not_none(fields.get('claimant_handle'), fields.get('claimantHandle'))
    if not isinstance(claimant_handle, str) or not _HANDLE_RE.match(claimant_handle):
        fail('invalid_field', 'invalid claimant_handle')
    repo = clean_bill_repo(fields.get('repo'))
    pr_number = _first_not_none(fields.get('pr_number'), fields.get('prNumber'))
    if not _is_safe_int(pr_number, 1, _MAX_ISSUE_NUMBER):
        fail('invalid_pr', 'pr_number must be a whole number from 1 to 10000000')
    merge_commit_sha = clean_sha(_first_not_none(fields.get('merge_commit_sha'), fields.get('mergeCommitSha')))
    claimed_at = _first_not_none(fields.get('claimed_at'), fields.get('claimedAt'), _now_iso_utc())
    try:
        _parse_iso_utc_ms(claimed_at, 'claimed_at')
    except ValueError:
        fail('invalid_field', 'invalid claimed_at')
    draft = {
        'protocol': BILL_CLAIM_PROTOCOL,
        'network': network,
        'bill_id': bill_id,
        'claimant_handle': claimant_handle,
        'claimant_pubkey': claimant_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'merge_commit_sha': merge_commit_sha,
        'claimed_at': claimed_at,
    }
    out = dict(draft)
    out['signature'] = schnorr_sign(bill_claim_statement(draft), sk, deterministic=deterministic)
    return out


def verify_bill_claim(inp) -> dict:
    c = inp['claim'] if (_is_obj(inp) and inp.get('protocol') != BILL_CLAIM_PROTOCOL
                         and _is_obj(inp.get('claim'))) else inp
    if not _is_obj(c):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claim'}
    if c.get('protocol') != BILL_CLAIM_PROTOCOL:
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(c.get('network'), str) or not _BILL_NET_RE.match(c['network']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(c.get('bill_id'), str) or not BILL_ID_RE.match(c['bill_id']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_bill_id'}
    if not isinstance(c.get('claimant_handle'), str) or not _HANDLE_RE.match(c['claimant_handle']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claimant_handle'}
    if (not isinstance(c.get('claimant_pubkey'), str) or not _PUBKEY_RE.match(c['claimant_pubkey'])
            or not is_valid_public_key(c['claimant_pubkey'])):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claimant_pubkey'}
    if not is_valid_bill_repo(c.get('repo')):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(c.get('pr_number'), 1, _MAX_ISSUE_NUMBER):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_pr_number'}
    if not isinstance(c.get('merge_commit_sha'), str) or not _SHA40_LOWER_RE.match(c['merge_commit_sha']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_merge_commit_sha'}
    if not _is_valid_iso_utc(c.get('claimed_at')):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claimed_at'}
    if not isinstance(c.get('signature'), str) or not _SIG_RE.match(c['signature']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_signature'}
    if not schnorr_verify(c['signature'], bill_claim_statement(c), c['claimant_pubkey']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': BILL_CLAIM_PROTOCOL,
        'kind': 'claim',
        'ok': True,
        'bill_id': c['bill_id'],
        'network': c['network'],
        'repo': c['repo'].lower(),
        'pr_number': c['pr_number'],
        'merge_commit_sha': c['merge_commit_sha'],
        'claimant_handle': c['claimant_handle'],
        'claimant_pubkey': c['claimant_pubkey'],
        'claimed_at': c['claimed_at'],
    }


def _verify_bill_bundle(raw_bill, raw_claim, *, now_ms=None) -> dict:
    b_res = verify_bill_post(raw_bill, now_ms=now_ms)
    if not b_res['ok']:
        return {
            'protocol': BILL_PROTOCOL,
            'kind': 'bundle',
            'ok': False,
            'reason': 'invalid_bill_signature' if b_res['reason'] == 'invalid_signature' else b_res['reason'],
        }
    c_res = verify_bill_claim(raw_claim)
    if not c_res['ok']:
        return {
            'protocol': BILL_PROTOCOL,
            'kind': 'bundle',
            'ok': False,
            'reason': 'invalid_claim_signature' if c_res['reason'] == 'invalid_signature' else c_res['reason'],
        }
    if c_res['bill_id'] != b_res['bill_id']:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'bill_id_mismatch'}
    if c_res['repo'] != b_res['repo']:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'repo_mismatch'}
    if c_res['network'] != b_res['network']:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'network_mismatch'}
    return {
        'protocol': BILL_PROTOCOL,
        'kind': 'bundle',
        'ok': True,
        'bill_id': b_res['bill_id'],
        'network': b_res['network'],
        'repo': b_res['repo'],
        'issue_number': b_res['issue_number'],
        'pr_number': c_res['pr_number'],
        'merge_commit_sha': c_res['merge_commit_sha'],
        'amount_units': b_res['amount_units'],
        'backing_tier': b_res['backing_tier'],
        'payment_hash': b_res['payment_hash'],
        'title': b_res['title'],
        'issuer_handle': b_res['issuer_handle'],
        'issuer_pubkey': b_res['issuer_pubkey'],
        'claimant_handle': c_res['claimant_handle'],
        'claimant_pubkey': c_res['claimant_pubkey'],
        'created_at': b_res['created_at'],
        'expires_at': b_res['expires_at'],
        'claimed_at': c_res['claimed_at'],
    }


def is_issue_bill_payload(inp) -> bool:
    if not _is_obj(inp):
        return False
    if inp.get('protocol') in (BILL_PROTOCOL, BILL_CLAIM_PROTOCOL):
        return True
    if 'bill' in inp or 'claim' in inp:
        return True
    return any(k in inp for k in (
        'issuer_handle', 'issue_number', 'amount_units', 'claimant_handle', 'merge_commit_sha'))


def verify_issue_bill_payload(inp, *, now_ms=None) -> dict:
    if not _is_obj(inp):
        return {'protocol': BILL_PROTOCOL, 'kind': 'unknown', 'ok': False, 'reason': 'invalid_payload'}
    has_bill_key = inp.get('bill') is not None
    has_claim_key = inp.get('claim') is not None
    looks_like_bill = 'issuer_handle' in inp or 'issue_number' in inp or 'amount_units' in inp
    looks_like_claim = 'claimant_handle' in inp or 'merge_commit_sha' in inp or 'pr_number' in inp
    if has_bill_key and has_claim_key:
        if not _is_obj(inp['bill']):
            return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'invalid_bill'}
        if not _is_obj(inp['claim']):
            return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'invalid_claim'}
        return _verify_bill_bundle(inp['bill'], inp['claim'], now_ms=now_ms)
    if has_bill_key and not has_claim_key:
        if not _is_obj(inp['bill']):
            return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_bill'}
        return verify_bill_post(inp['bill'], now_ms=now_ms)
    if not has_bill_key and has_claim_key:
        if not _is_obj(inp['claim']):
            return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claim'}
        if looks_like_bill:
            return _verify_bill_bundle(inp, inp['claim'], now_ms=now_ms)
        return verify_bill_claim(inp['claim'])
    if (inp.get('protocol') == BILL_CLAIM_PROTOCOL
            or (inp.get('protocol') is None and looks_like_claim and not looks_like_bill)):
        return verify_bill_claim(inp)
    if inp.get('protocol') == BILL_PROTOCOL or looks_like_bill:
        return verify_bill_post(inp, now_ms=now_ms)
    if looks_like_claim:
        return verify_bill_claim(inp)
    return {'protocol': BILL_PROTOCOL, 'kind': 'unknown', 'ok': False, 'reason': 'invalid_payload'}
