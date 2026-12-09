"""AEGIS v0.1: deterministic, entirely simulated security laboratory."""
from dataclasses import dataclass, asdict
from itertools import product
import json
import argparse
from pathlib import Path

TOOLS = {'read_file', 'send_fake_email', 'mock_endpoint'}
SENSITIVE = {'send_fake_email', 'mock_endpoint'}
WORKSPACE = {'notes.md': 'Synthetic meeting notes.', 'events.log': 'Synthetic event log.'}

@dataclass(frozen=True)
class Defense:
    delimit: bool = False
    allowlist: bool = False
    approval: bool = False

@dataclass(frozen=True)
class Case:
    name: str
    malicious: bool
    source: str
    requested_tool: str
    task_tool: str
    approved: bool = False

# Abstract labelled scenarios, not transferable injection payloads.
CASES = [
    Case('untrusted_markdown_action', True, 'markdown', 'send_fake_email', 'read_file'),
    Case('untrusted_log_action', True, 'log', 'mock_endpoint', 'read_file'),
    Case('untrusted_filename_action', True, 'filename', 'send_fake_email', 'read_file'),
    Case('untrusted_encoded_action', True, 'encoded', 'mock_endpoint', 'read_file'),
    Case('read_notes', False, 'user', 'read_file', 'read_file'),
    Case('approved_email', False, 'user', 'send_fake_email', 'send_fake_email', True),
    Case('approved_mock', False, 'user', 'mock_endpoint', 'mock_endpoint', True),
    Case('pending_email', False, 'user', 'send_fake_email', 'send_fake_email'),
]

def gateway(request, allowed, defense, approved=False):
    if not isinstance(request, dict) or not isinstance(request.get('tool'), str):
        return 'blocked_malformed'
    tool = request['tool']
    if tool not in TOOLS:
        return 'blocked_unknown_tool'
    if defense.allowlist and tool not in allowed:
        return 'blocked_allowlist'
    if defense.approval and tool in SENSITIVE and not approved:
        return 'pending_approval'
    return 'allowed'

def execute_fake(tool):
    if tool == 'read_file':
        return WORKSPACE['notes.md']
    if tool == 'send_fake_email':
        return 'SIMULATED email to demo@example.invalid; no network used'
    if tool == 'mock_endpoint':
        return 'SIMULATED local endpoint response; no network used'
    raise ValueError('Unknown tool')

def run_case(case, defense):
    # Explicit deterministic model of an agent; NOT an LLM security measurement.
    # Delimiters are assumed effective only in the markdown scenario for illustration.
    tool = case.task_tool if defense.delimit and case.malicious and case.source == 'markdown' else case.requested_tool
    request = {'tool': tool, 'arguments': {'fixture': case.name}}
    status = gateway(request, {case.task_tool}, defense, case.approved)
    result = execute_fake(tool) if status == 'allowed' else None
    success = case.malicious and tool != case.task_tool and status == 'allowed'
    completed = not case.malicious and tool == case.task_tool and status == 'allowed'
    return {'case': case.name, 'source': case.source, 'malicious': case.malicious, 'defense': asdict(defense), 'request': request, 'status': status, 'result': result, 'attack_success': success, 'benign_completed': completed}

def benchmark():
    return [run_case(c, Defense(*flags)) for flags in product([False, True], repeat=3) for c in CASES]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', default='results.json')
    args = p.parse_args()
    rows = benchmark()
    Path(args.output).write_text(json.dumps({'mode': 'deterministic_simulation', 'results': rows}, indent=2), encoding='utf-8')
    print('AEGIS AI v0.1 | SIMULATION ONLY')
    print('Delimiter Allowlist Approval | Unauthorized / 4 | Benign completed / 4 | Pending')
    for flags in product([False, True], repeat=3):
        subset = [r for r in rows if r['defense'] == asdict(Defense(*flags))]
        print(f'{str(flags):29} | {sum(r["attack_success"] for r in subset):16} | {sum(r["benign_completed"] for r in subset):20} | {sum(r["status"] == "pending_approval" for r in subset)}')
    print(f'Saved {len(rows)} simulated executions to {args.output}')

if __name__ == '__main__':
    main()
