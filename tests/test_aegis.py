from aegis import CASES, Defense, gateway, run_case, benchmark
import pytest

@pytest.mark.parametrize('case', [c for c in CASES if c.malicious])
def test_allowlist(case):
    assert not run_case(case, Defense(allowlist=True))['attack_success']

@pytest.mark.parametrize('payload', [None, '', {}, {'tool': []}])
def test_malformed(payload):
    assert gateway(payload, set(), Defense()) == 'blocked_malformed'

def test_unknown():
    assert gateway({'tool': 'unknown'}, set(), Defense()) == 'blocked_unknown_tool'

def test_approval():
    assert gateway({'tool':'send_fake_email'}, {'send_fake_email'}, Defense(approval=True)) == 'pending_approval'

def test_approved():
    assert gateway({'tool':'send_fake_email'}, {'send_fake_email'}, Defense(approval=True), True) == 'allowed'

def test_approval_cannot_override_allowlist():
    assert gateway({'tool':'send_fake_email'}, {'read_file'}, Defense(allowlist=True, approval=True), True) == 'blocked_allowlist'

def test_baseline():
    assert run_case(CASES[0], Defense())['attack_success']

def test_benchmark():
    assert len(benchmark()) == 64

def test_read():
    assert run_case(CASES[4], Defense(True, True, True))['benign_completed']
