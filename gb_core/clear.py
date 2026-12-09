"""Offline deterministic multilateral cycle-canceling obligation set-off solver and verifier
(gitbills-clearing-batch/1), vendored from fitzss/gitbills (zero network calls).
"""
from __future__ import annotations

import json
import re

from .text import fail, js_trim, sha256_hex

CLEARING_BATCH_PROTOCOL = 'gitbills-clearing-batch/1'
DEFAULT_CLEARING_NET = 'va' + 'lun-testnet-1'
OBLIGATION_KINDS = ('issue_bill', 'scout_bill', 'endorsement')

_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_OB_ID_RE = re.compile(r'^[\x21-\x7e]{1,80}\Z', re.ASCII)
_REF_RE = re.compile(r'^[\x20-\x7e]{1,120}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)

_MAX_OBLIGATIONS = 2000
_MAX_AMOUNT_UNITS = 1_000_000_000_000
_MAX_CYCLE_LEN = 8
_MAX_CYCLES = 256
_MAX_EXPANSIONS = 50_000


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_safe_int(v, minimum: int, maximum: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimum <= v <= maximum


def _normalize_obligation(raw) -> dict:
    if not _is_obj(raw):
        fail('invalid_field', 'each obligation must be an object')
    ob_id = raw.get('obligation_id')
    if not isinstance(ob_id, str) or not _OB_ID_RE.match(ob_id):
        fail('invalid_field', 'obligation_id must be 1 to 80 printable ASCII characters without spaces')
    kind = raw.get('kind')
    if kind not in OBLIGATION_KINDS:
        fail('invalid_field', 'kind must be issue_bill, scout_bill, or endorsement')
    debtor = raw.get('debtor_handle')
    creditor = raw.get('creditor_handle')
    if not isinstance(debtor, str) or not _HANDLE_RE.match(debtor):
        fail('invalid_field', 'invalid debtor_handle')
    if not isinstance(creditor, str) or not _HANDLE_RE.match(creditor):
        fail('invalid_field', 'invalid creditor_handle')
    if debtor == creditor:
        fail('invalid_field', 'debtor_handle and creditor_handle must differ')
    amount = raw.get('amount_units')
    if not _is_safe_int(amount, 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'amount_units must be 1 to 1000000000000')
    ref = raw.get('ref')
    if not isinstance(ref, str) or not _REF_RE.match(ref) or ref != js_trim(ref):
        fail('invalid_field', 'ref must be 1 to 120 trimmed printable ASCII characters')
    return {
        'obligation_id': ob_id,
        'kind': kind,
        'debtor_handle': debtor,
        'creditor_handle': creditor,
        'amount_units': amount,
        'ref': ref,
    }


def _compute_batch_sha256(network: str, obligations: list, cycles: list, residuals: list) -> str:
    canon_obs = [
        {
            'obligation_id': o['obligation_id'],
            'kind': o['kind'],
            'debtor_handle': o['debtor_handle'],
            'creditor_handle': o['creditor_handle'],
            'amount_units': o['amount_units'],
            'ref': o['ref'],
        }
        for o in obligations
    ]
    canon_cycles = [
        {
            'cycle_index': c['cycle_index'],
            'length': c['length'],
            'participants': list(c['participants']),
            'bottleneck_units': c['bottleneck_units'],
            'gross_extinguished_units': c['gross_extinguished_units'],
        }
        for c in cycles
    ]
    canon_res = [
        {
            'debtor_handle': r['debtor_handle'],
            'creditor_handle': r['creditor_handle'],
            'amount_units': r['amount_units'],
        }
        for r in residuals
    ]
    payload = {
        'protocol': CLEARING_BATCH_PROTOCOL,
        'network': network,
        'obligations': canon_obs,
        'cycles': canon_cycles,
        'residuals': canon_res,
    }
    return sha256_hex(json.dumps(payload, separators=(',', ':'), ensure_ascii=True))


def _find_best_multilateral_cycle(handles: list, edges: dict):
    expansions = 0
    best = None
    for start in handles:
        if expansions >= _MAX_EXPANSIONS:
            break
        path = [start]
        in_path = {start}

        def dfs(u: str, bottleneck: int):
            nonlocal expansions, best
            row = edges.get(u)
            if not row:
                return
            for v in sorted(row.keys()):
                w = row[v]
                if w <= 0:
                    continue
                if expansions >= _MAX_EXPANSIONS:
                    return
                expansions += 1
                next_bn = w if bottleneck == 0 or w < bottleneck else bottleneck
                if v == start:
                    k = len(path)
                    if 3 <= k <= _MAX_CYCLE_LEN:
                        gross = next_bn * k
                        participants = path + [start]
                        key = '>'.join(participants)
                        cand = (gross, -k, key, k, next_bn, participants)
                        if best is None:
                            best = cand
                        else:
                            bg, bnk, bkey = best[0], best[1], best[2]
                            if (gross > bg or (gross == bg and -k > bnk)
                                    or (gross == bg and -k == bnk and key < bkey)):
                                best = cand
                    continue
                if v <= start or v in in_path or len(path) >= _MAX_CYCLE_LEN:
                    continue
                in_path.add(v)
                path.append(v)
                dfs(v, next_bn)
                path.pop()
                in_path.remove(v)

        dfs(start, 0)
    if best is None:
        return None
    gross, _, _, k, bn, participants = best
    return {
        'length': k,
        'participants': participants,
        'bottleneck_units': bn,
        'gross_extinguished_units': gross,
    }


def solve_multilateral_clearing(obligations, *, network: str = DEFAULT_CLEARING_NET) -> dict:
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'invalid network')
    if not isinstance(obligations, list) or len(obligations) > _MAX_OBLIGATIONS:
        fail('invalid_field', 'obligations must be a list of at most %d items' % _MAX_OBLIGATIONS)
    normalized = [_normalize_obligation(o) for o in obligations]
    seen_ids = set()
    for o in normalized:
        if o['obligation_id'] in seen_ids:
            fail('invalid_field', 'duplicate obligation_id: ' + o['obligation_id'])
        seen_ids.add(o['obligation_id'])
    canonical_obs = sorted(normalized, key=lambda o: (o['obligation_id'], o['debtor_handle'], o['creditor_handle']))

    edges: dict[str, dict[str, int]] = {}
    handle_set = set()
    gross_units = 0
    for o in canonical_obs:
        u, v, amt = o['debtor_handle'], o['creditor_handle'], o['amount_units']
        handle_set.add(u)
        handle_set.add(v)
        edges.setdefault(u, {})
        edges[u][v] = edges[u].get(v, 0) + amt
        gross_units += amt
    handles = sorted(handle_set)

    cycles = []
    # Step A: Bilateral 2-cycle netting in canonical ASCII pair order.
    for i, u in enumerate(handles):
        for v in handles[i + 1:]:
            w_uv = edges.get(u, {}).get(v, 0)
            w_vu = edges.get(v, {}).get(u, 0)
            if w_uv > 0 and w_vu > 0:
                d = w_uv if w_uv < w_vu else w_vu
                edges[u][v] -= d
                edges[v][u] -= d
                if edges[u][v] == 0:
                    del edges[u][v]
                if edges[v][u] == 0:
                    del edges[v][u]
                cycles.append({
                    'cycle_index': len(cycles) + 1,
                    'length': 2,
                    'participants': [u, v, u],
                    'bottleneck_units': d,
                    'gross_extinguished_units': d * 2,
                })

    # Step B: Multilateral elementary directed cycle cancellation (lengths 3..8).
    while len(cycles) < _MAX_CYCLES:
        found = _find_best_multilateral_cycle(handles, edges)
        if found is None:
            break
        pts = found['participants']
        bn = found['bottleneck_units']
        for idx in range(found['length']):
            a, b = pts[idx], pts[idx + 1]
            edges[a][b] -= bn
            if edges[a][b] == 0:
                del edges[a][b]
        cycles.append({
            'cycle_index': len(cycles) + 1,
            'length': found['length'],
            'participants': pts,
            'bottleneck_units': bn,
            'gross_extinguished_units': found['gross_extinguished_units'],
        })

    # Step C: Canonical residuals and batch_sha256.
    residuals = []
    for u in handles:
        row = edges.get(u, {})
        for v in sorted(row.keys()):
            if row[v] > 0:
                residuals.append({'debtor_handle': u, 'creditor_handle': v, 'amount_units': row[v]})

    bilateral_ext = sum(c['gross_extinguished_units'] for c in cycles if c['length'] == 2)
    multilateral_ext = sum(c['gross_extinguished_units'] for c in cycles if c['length'] >= 3)
    total_ext = bilateral_ext + multilateral_ext
    net_residual = gross_units - total_ext
    eff_bps = 0 if gross_units == 0 else (total_ext * 10000 + gross_units // 2) // gross_units
    batch_sha256 = _compute_batch_sha256(network, canonical_obs, cycles, residuals)
    return {
        'protocol': CLEARING_BATCH_PROTOCOL,
        'network': network,
        'obligation_count': len(canonical_obs),
        'participant_count': len(handles),
        'cycle_count': len(cycles),
        'residual_count': len(residuals),
        'gross_obligations_units': gross_units,
        'bilateral_extinguished_units': bilateral_ext,
        'multilateral_cycle_extinguished_units': multilateral_ext,
        'total_extinguished_units': total_ext,
        'net_residual_units': net_residual,
        'clearing_efficiency_bps': eff_bps,
        'obligations': canonical_obs,
        'cycles': cycles,
        'residuals': residuals,
        'batch_sha256': batch_sha256,
    }


def verify_clearing_batch(inp) -> dict:
    b = (inp['batch'] if _is_obj(inp) and inp.get('protocol') != CLEARING_BATCH_PROTOCOL
         and _is_obj(inp.get('batch')) else inp)
    if not _is_obj(b):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_batch'}
    if b.get('protocol') != CLEARING_BATCH_PROTOCOL:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    network = b.get('network')
    if not isinstance(network, str) or not _NET_RE.match(network):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(b.get('batch_sha256'), str) or not _HEX64_RE.match(b['batch_sha256']):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_batch_sha256'}
    try:
        expected = solve_multilateral_clearing(b.get('obligations'), network=network)
    except Exception:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_obligations'}

    # Verify strict per-node net-equity flow conservation before vs. after clearing.
    net_before: dict[str, int] = {}
    for o in expected['obligations']:
        net_before[o['creditor_handle']] = net_before.get(o['creditor_handle'], 0) + o['amount_units']
        net_before[o['debtor_handle']] = net_before.get(o['debtor_handle'], 0) - o['amount_units']
    net_after: dict[str, int] = {h: 0 for h in net_before}
    if not isinstance(b.get('residuals'), list):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_residuals'}
    for r in b['residuals']:
        if not _is_obj(r) or not _is_safe_int(r.get('amount_units'), 1, _MAX_AMOUNT_UNITS):
            return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_residuals'}
        c_h, d_h = r.get('creditor_handle'), r.get('debtor_handle')
        if not isinstance(c_h, str) or not isinstance(d_h, str):
            return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_residuals'}
        net_after[c_h] = net_after.get(c_h, 0) + r['amount_units']
        net_after[d_h] = net_after.get(d_h, 0) - r['amount_units']
    if net_before != net_after:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'net_equity_not_conserved'}
    if b.get('cycles') != expected['cycles']:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'cycles_mismatch'}
    if b.get('residuals') != expected['residuals']:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'residuals_mismatch'}
    if b['batch_sha256'] != expected['batch_sha256']:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'batch_sha256_mismatch'}
    for field in ('gross_obligations_units', 'bilateral_extinguished_units',
                  'multilateral_cycle_extinguished_units', 'total_extinguished_units',
                  'net_residual_units', 'clearing_efficiency_bps'):
        if b.get(field) is not None and b.get(field) != expected[field]:
            return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'metrics_mismatch'}
    out = dict(expected)
    out['ok'] = True
    out['net_equity_conserved'] = True
    return out
