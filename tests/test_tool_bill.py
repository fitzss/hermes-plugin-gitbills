"""gitbills_verify_bill: offline secp256k1 Schnorr and BLAKE2b-256 verification of signed Bill-of-Exchange hops and
multi-hop chains, circular par set-off (`loop_closed`) and velocity. Never reaches the network, disk or shell, and
never raises."""
import hashlib
import json
import unittest
from unittest import mock

from helpers import attest, bill, challenge, clear, issue_bill, remote, schnorr, tools

CHAIN_ID = 'vend_a1b2c3d4e5f60718'
EXPIRES = '2026-12-30T00:00:00Z'
NOW_MS = bill.parse_expiry_ms('2026-12-10T00:00:00Z')


def _sk(label: str) -> str:
    return hashlib.sha256(('gitbills-test-' + label).encode('ascii')).hexdigest()


ALICE_SK = _sk('alice')
BOB_SK = _sk('bob')
CAROL_SK = _sk('carol')
EVE_SK = _sk('eve')


def _circular_three_hop_chain() -> list:
    hop1 = bill.sign_endorsement_hop({
        'chain_id': CHAIN_ID,
        'hop_index': 1,
        'prev_hop_sha256': bill.ZERO_HASH,
        'origin_ref': 'octo/widgets#10',
        'endorser_handle': 'alice',
        'endorsee_handle': 'bob',
        'amount_micro_credits': 100_000,
        'purpose': 'relay_bounty',
        'target_ref': 'octo/widgets#11',
        'expires_at': EXPIRES,
    }, ALICE_SK, deterministic=True)
    hop2 = bill.sign_endorsement_hop({
        'chain_id': CHAIN_ID,
        'hop_index': 2,
        'prev_hop_sha256': bill.endorse_hop_digest(hop1),
        'origin_ref': 'octo/widgets#10',
        'endorser_handle': 'bob',
        'endorsee_handle': 'carol',
        'amount_micro_credits': 100_000,
        'purpose': 'vouch_pr',
        'target_ref': 'octo/widgets#12',
        'expires_at': EXPIRES,
    }, BOB_SK, deterministic=True)
    hop3 = bill.sign_endorsement_hop({
        'chain_id': CHAIN_ID,
        'hop_index': 3,
        'prev_hop_sha256': bill.endorse_hop_digest(hop2),
        'origin_ref': 'octo/widgets#10',
        'endorser_handle': 'carol',
        'endorsee_handle': 'alice',
        'amount_micro_credits': 100_000,
        'purpose': 'pay_peer',
        'target_ref': 'octo/widgets#10',
        'expires_at': EXPIRES,
    }, CAROL_SK, deterministic=True)
    return [hop1, hop2, hop3]


def run(args):
    return tools.run('gitbills_verify_bill', args)


class ValidChains(unittest.TestCase):
    def test_a_three_hop_circular_chain_closes_the_loop_with_velocity_three(self):
        hops = _circular_three_hop_chain()
        with mock.patch.object(remote, 'DEFAULT_OPENER', side_effect=AssertionError('network touched')):
            out = run({'bill': json.dumps(hops), 'now_ms': NOW_MS})
        self.assertTrue(out['ok'], out)
        self.assertEqual(out['protocol'], bill.ENDORSE_PROTO)
        self.assertEqual(out['chain_id'], CHAIN_ID)
        self.assertEqual(out['origin_ref'], 'octo/widgets#10')
        self.assertEqual(out['hop_count'], 3)
        self.assertEqual(out['parties'], ['alice', 'bob', 'carol', 'alice'])
        self.assertEqual(out['current_holder'], 'alice')
        self.assertEqual(out['face_micro_credits'], 100_000)
        self.assertEqual(out['current_micro_credits'], 100_000)
        self.assertEqual(out['total_endorsed_micro_credits'], 300_000)
        self.assertEqual(out['velocity_multiplier'], 3)
        self.assertEqual(out['velocity_bps'], 30_000)
        self.assertEqual(out['distinct_holders_velocity'], 3)
        self.assertIs(out['loop_closed'], True)
        self.assertEqual(out['chain_sha256'], bill.endorse_hop_digest(hops[2]))
        self.assertEqual(out['plugin'], 'gitbills 0.9.0')


class AtomicIssueBillVerification(unittest.TestCase):
    def test_signed_issue_bill_and_merge_claim_bundle_verifies_offline(self):
        signed_bill = issue_bill.sign_bill_post({
            'bill_id': 'gbb_b0988994dd6e5c5f',
            'issuer_handle': 'alice',
            'repo': 'astral-sh/ruff',
            'issue_number': 31603,
            'amount_units': 150_000,
            'backing_tier': 'credit',
            'title': 'Fix ty repr() of string literals',
            'created_at': '2026-12-08T12:00:00Z',
            'expires_at': EXPIRES,
        }, ALICE_SK, deterministic=True)
        signed_claim = issue_bill.sign_bill_claim({
            'bill_id': 'gbb_b0988994dd6e5c5f',
            'claimant_handle': 'bob',
            'repo': 'astral-sh/ruff',
            'pr_number': 31603,
            'merge_commit_sha': '7dab3eb0bb79078e28cf2df4a37b7677f475e3d6',
            'claimed_at': '2026-12-09T12:00:00Z',
        }, BOB_SK, deterministic=True)
        with mock.patch.object(remote, 'DEFAULT_OPENER', side_effect=AssertionError('network touched')):
            out = run({'bill': json.dumps({'bill': signed_bill, 'claim': signed_claim}), 'now_ms': NOW_MS})
        self.assertTrue(out['ok'], out)
        self.assertEqual(out['kind'], 'bundle')
        self.assertEqual(out['bill_id'], 'gbb_b0988994dd6e5c5f')
        self.assertEqual(out['repo'], 'astral-sh/ruff')
        self.assertEqual(out['amount_units'], 150_000)
        self.assertEqual(out['issuer_handle'], 'alice')
        self.assertEqual(out['claimant_handle'], 'bob')
        self.assertEqual(out['plugin'], 'gitbills 0.9.0')
        tampered = dict(signed_claim, merge_commit_sha='0' * 40)
        bad = run({'bill': json.dumps({'bill': signed_bill, 'claim': tampered}), 'now_ms': NOW_MS})
        self.assertEqual((bad['ok'], bad['reason']), (False, 'invalid_claim_signature'))


class ExecutionAttestationAndMultilateralClearing(unittest.TestCase):
    def test_git_commit_trailer_attestation_verifies_offline(self):
        signed_att = attest.sign_attestation({
            'attestation_id': 'gba_1122334455667788',
            'attester_handle': 'alice',
            'repo': 'pylint-dev/pylint',
            'pr_number': 11948,
            'base_sha': 'f387929aad43ea627c3ea7f149b9f3a3460a63ae',
            'head_sha': '1ba1516ffbbf950a57a4ee9b230358b3633be060',
            'diff_sha256': '0ff823cad2f4072d9e04a9b1e381c00ab0c4358c88056fd67fd1ec7a5e6b0812',
            'test_files': ['tests/functional/l/logging/logging_too_many_args_new_style.py'],
            'test_command': 'pytest tests/test_functional.py -k logging',
            'fail_before_exit': 1,
            'pass_after_exit': 0,
            'risk_grade': 'A',
            'created_at': '2026-12-08T23:00:00Z',
        }, ALICE_SK, deterministic=True)
        commit_msg = 'Fix logging-too-many-args\n\n' + attest.format_attestation_trailer(signed_att) + '\n'
        with mock.patch.object(remote, 'DEFAULT_OPENER', side_effect=AssertionError('network touched')):
            out = run({'bill': commit_msg})
        self.assertTrue(out['ok'], out)
        self.assertEqual(out['protocol'], 'gitbills-attestation/1')
        self.assertEqual(out['repo'], 'pylint-dev/pylint')
        self.assertEqual(out['pr_number'], 11948)
        self.assertEqual(out['attester_handle'], 'alice')

    def test_multilateral_cycle_canceling_clearing_conserves_net_equity(self):
        obs = [
            {'obligation_id': 'gbb_0000000000000001', 'kind': 'issue_bill', 'debtor_handle': 'alice',
             'creditor_handle': 'bob', 'amount_units': 150_000, 'ref': 'astral-sh/ruff#31603'},
            {'obligation_id': 'gbs_0000000000000002', 'kind': 'scout_bill', 'debtor_handle': 'bob',
             'creditor_handle': 'carol', 'amount_units': 100_000, 'ref': 'pylint-dev/pylint#11948'},
            {'obligation_id': 'vend_0000000000000003', 'kind': 'endorsement', 'debtor_handle': 'carol',
             'creditor_handle': 'alice', 'amount_units': 120_000, 'ref': 'pytest-dev/pytest#15560'},
        ]
        with mock.patch.object(remote, 'DEFAULT_OPENER', side_effect=AssertionError('network touched')):
            solved = tools.run('gitbills_clear', {'input': json.dumps(obs)})
            verified = tools.run('gitbills_clear', {'input': json.dumps(solved)})
        self.assertTrue(solved['ok'], solved)
        self.assertEqual(solved['gross_obligations_units'], 370_000)
        self.assertEqual(solved['multilateral_cycle_extinguished_units'], 300_000)
        self.assertEqual(solved['net_residual_units'], 70_000)
        self.assertTrue(verified['ok'], verified)
        self.assertTrue(verified['net_equity_conserved'])

    def test_residual_settlement_and_challenge_verify_offline(self):
        signed_res = clear.sign_residual_settlement({
            'residual_id': 'gbr_1122334455667788',
            'batch_sha256': '38c956c67e4dbc98a3e07574c45552c3d9893fe2afe773eba5aae005544fa635',
            'debtor_handle': 'alice',
            'payer_handle': 'alice',
            'creditor_handle': 'bob',
            'amount_units': 30_000,
            'preimage': 'ec1261b7e422d1995816766908b93aa6e6fc7076a1c473c44cbc9ab83b9c09db',
            'settled_at': '2026-12-09T02:00:00Z',
        }, ALICE_SK, deterministic=True)
        signed_ch = challenge.sign_challenge({
            'challenge_id': 'gbc_8877665544332211',
            'target_attestation_id': 'gba_1122334455667788',
            'challenger_handle': 'bob',
            'base_sha': 'f387929aad43ea627c3ea7f149b9f3a3460a63ae',
            'head_sha': '1ba1516ffbbf950a57a4ee9b230358b3633be060',
            'observed_diff_sha256': '0ff823cad2f4072d9e04a9b1e381c00ab0c4358c88056fd67fd1ec7a5e6b0812',
            'command_sha256': 'a' * 64,
            'observed_fail_before_exit': 0,
            'observed_pass_after_exit': 0,
            'created_at': '2026-12-09T02:05:00Z',
        }, BOB_SK, deterministic=True)
        with mock.patch.object(remote, 'DEFAULT_OPENER', side_effect=AssertionError('network touched')):
            res_out = tools.run('gitbills_clear', {'input': json.dumps(signed_res)})
            res_via_verify = run({'bill': json.dumps(signed_res)})
            res_wrapped = run({'bill': json.dumps({'settlement': signed_res})})
            ch_out = run({'bill': json.dumps(signed_ch)})
        self.assertTrue(res_out['ok'], res_out)
        self.assertEqual(res_out['mode'], 'verify_residual')
        self.assertTrue(res_via_verify['ok'], res_via_verify)
        self.assertEqual(res_via_verify['protocol'], 'gitbills-residual-settle/1')
        self.assertEqual(res_via_verify['residual_id'], 'gbr_1122334455667788')
        self.assertTrue(res_wrapped['ok'], res_wrapped)
        self.assertTrue(ch_out['ok'], ch_out)
        self.assertEqual(ch_out['outcome'], 'disputed')

        bad_res = dict(signed_res, preimage='0' * 64)
        self.assertIs(run({'bill': json.dumps(bad_res)})['ok'], False)
        bad_ch = dict(signed_ch, observed_pass_after_exit=2)
        self.assertIs(run({'bill': json.dumps(bad_ch)})['ok'], False)

    def test_single_hop_and_wrapped_payload_shapes_verify_through_the_handler(self):
        hops = _circular_three_hop_chain()
        handler = tools.make_handlers()['gitbills_verify_bill']
        single = json.loads(handler({'bill': json.dumps(hops[0]), 'now_ms': NOW_MS}, task_id='t'))
        self.assertEqual((single['ok'], single['hop_count'], single['loop_closed'], single['velocity_multiplier'],
                          single['current_holder']), (True, 1, False, 1, 'bob'))
        wrapped = json.loads(handler({'bill': json.dumps({'hops': hops}), 'now_ms': NOW_MS}))
        self.assertEqual((wrapped['ok'], wrapped['loop_closed'], wrapped['velocity_multiplier']), (True, True, 3))
        direct = run({'bill': hops, 'now_ms': NOW_MS})
        self.assertTrue(direct['ok'] and direct['loop_closed'])

    def test_schnorr_key_derivation_and_verification_round_trip(self):
        pk = schnorr.derive_public_key(ALICE_SK)
        self.assertTrue(schnorr.is_valid_public_key(pk))
        sig = schnorr.schnorr_sign('hello bill', ALICE_SK, deterministic=True, pubkey=pk)
        self.assertTrue(schnorr.schnorr_verify(sig, 'hello bill', pk))
        self.assertFalse(schnorr.schnorr_verify(sig, 'altered bill', pk))


class TamperedAndInvalidChains(unittest.TestCase):
    def test_a_tampered_signature_or_field_fails_verification(self):
        hops = _circular_three_hop_chain()
        bad_sig = [dict(h) for h in hops]
        sig = bad_sig[1]['signature']
        flipped = sig[:-1] + ('0' if sig[-1] != '0' else '1')
        bad_sig[1]['signature'] = flipped
        out = run({'bill': json.dumps(bad_sig), 'now_ms': NOW_MS})
        self.assertIs(out['ok'], False)
        self.assertEqual((out['reason'], out['hop_index']), ('invalid_signature_or_expired', 2))

        bad_msg = [dict(h) for h in hops]
        bad_msg[2]['target_ref'] = 'octo/widgets#999'
        out = run({'bill': json.dumps(bad_msg), 'now_ms': NOW_MS})
        self.assertIs(out['ok'], False)
        self.assertEqual((out['reason'], out['hop_index']), ('invalid_signature_or_expired', 3))

    def test_broken_hash_wrong_holder_inflation_expiry_and_key_mismatch_fail(self):
        hops = _circular_three_hop_chain()

        broken = [dict(h) for h in hops]
        broken[1]['prev_hop_sha256'] = 'f' * 64
        self.assertEqual(run({'bill': json.dumps(broken), 'now_ms': NOW_MS})['reason'], 'broken_prev_hash')

        inflated_hop2 = bill.sign_endorsement_hop({
            'chain_id': CHAIN_ID,
            'hop_index': 2,
            'prev_hop_sha256': bill.endorse_hop_digest(hops[0]),
            'origin_ref': 'octo/widgets#10',
            'endorser_handle': 'bob',
            'endorsee_handle': 'carol',
            'amount_micro_credits': 200_000,
            'purpose': 'vouch_pr',
            'target_ref': 'octo/widgets#12',
            'expires_at': EXPIRES,
        }, BOB_SK, deterministic=True)
        self.assertEqual(run({'bill': json.dumps([hops[0], inflated_hop2]), 'now_ms': NOW_MS})['reason'],
                         'amount_inflation')

        wrong_holder_hop2 = bill.sign_endorsement_hop({
            'chain_id': CHAIN_ID,
            'hop_index': 2,
            'prev_hop_sha256': bill.endorse_hop_digest(hops[0]),
            'origin_ref': 'octo/widgets#10',
            'endorser_handle': 'carol',
            'endorsee_handle': 'alice',
            'amount_micro_credits': 100_000,
            'purpose': 'pay_peer',
            'target_ref': 'octo/widgets#12',
            'expires_at': EXPIRES,
        }, CAROL_SK, deterministic=True)
        self.assertEqual(run({'bill': json.dumps([hops[0], wrong_holder_hop2]), 'now_ms': NOW_MS})['reason'],
                         'wrong_holder')

        expired_now = bill.parse_expiry_ms('2027-01-05T00:00:00Z')
        self.assertEqual(run({'bill': json.dumps(hops), 'now_ms': expired_now})['reason'],
                         'invalid_signature_or_expired')

        hop4_impersonated = bill.sign_endorsement_hop({
            'chain_id': CHAIN_ID,
            'hop_index': 4,
            'prev_hop_sha256': bill.endorse_hop_digest(hops[2]),
            'origin_ref': 'octo/widgets#10',
            'endorser_handle': 'alice',
            'endorsee_handle': 'bob',
            'amount_micro_credits': 100_000,
            'purpose': 'pay_peer',
            'target_ref': 'octo/widgets#13',
            'expires_at': EXPIRES,
        }, EVE_SK, deterministic=True)
        out = run({'bill': json.dumps(hops + [hop4_impersonated]), 'now_ms': NOW_MS})
        self.assertEqual((out['ok'], out['reason'], out['hop_index']), (False, 'key_mismatch', 4))


class BadArgumentsNeverRaise(unittest.TestCase):
    def test_invalid_arguments_always_return_ok_false(self):
        hops = _circular_three_hop_chain()
        valid_json = json.dumps(hops)
        handler = tools.make_handlers()['gitbills_verify_bill']
        cases = [
            None,
            'not-an-object',
            42,
            [],
            {},
            {'bill': None},
            {'bill': 123},
            {'bill': True},
            {'bill': ''},
            {'bill': '{not valid json'},
            {'bill': '123'},
            {'bill': '"just a string"'},
            {'bill': '[]'},
            {'bill': 'x' * (tools.MAX_TEXT_ARG + 1)},
            {'bill': valid_json, 'now_ms': 'yesterday'},
            {'bill': valid_json, 'now_ms': 0},
            {'bill': valid_json, 'now_ms': -5},
            {'bill': valid_json, 'now_ms': True},
        ]
        for bad in cases:
            with self.subTest(bad=str(bad)[:60]):
                out = json.loads(handler(bad))
                self.assertIs(out['ok'], False)


if __name__ == '__main__':
    unittest.main()
