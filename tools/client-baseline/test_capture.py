"""Focused collector tests: no CLI execution, real credentials, or network."""
import importlib.util
import json
from pathlib import Path
import struct
import pytest

spec = importlib.util.spec_from_file_location("capture", Path(__file__).with_name("capture.py"))
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)


def test_projection_is_allowlisted_and_identity_links_survive():
    uid = "01234567-89ab-4cde-8fab-0123456789ab"
    body = {"model": "synthetic-model", "stream": True,
            "metadata": {"user_id": '{"device_id":"' + "a" * 64 + '","account_uuid":"","session_id":"' + uid + '","extra":"SECRET"}'},
            "client_metadata": {"session_id":uid, "unknown":"SECRET"},
            "messages": [{"role": "user", "content": "PRIVATE PROMPT"}],
            "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.325.abc; cc_entrypoint=cli;"},
                       {"type": "text", "text": "PRIVATE SYSTEM"}],
            "untrusted": "SECRET"}
    result = capture.project_request("POST", "/v1/messages?beta=true", [
        ("authorization", "Bearer SECRET"), ("x-unknown", "SECRET"),
        ("x-claude-code-session-id", uid), ("user-agent", "claude-cli/2.1.325 (external, cli)")], body)
    encoded = capture.json.dumps(result)
    for secret in ("PRIVATE", "SECRET", uid, "a" * 64):
        assert secret not in encoded
    assert result["body"]["metadata"]["user_id"]["session_id"] == result["headers"]["x-claude-code-session-id"]
    assert result["body"]["attribution"][0].endswith("cc_entrypoint=cli;")
    assert "authorization" in result["header_names"]
    assert "authorization" not in result["headers"]
    assert result['identity_shapes'] == {'<id-1>':'uuid-v4','<id-2>':'hex64'}


def test_identity_aliases_can_span_requests_without_exporting_values():
    tokens = {}
    a = capture.project_request('POST','/v1/messages',[('x-claude-code-session-id','11111111-1111-4111-8111-111111111111')],{},tokens)
    b = capture.project_request('POST','/v1/messages',[('x-claude-code-session-id','22222222-2222-4222-8222-222222222222')],{},tokens)
    c = capture.project_request('POST','/v1/messages',[('x-claude-code-session-id','11111111-1111-4111-8111-111111111111')],{},tokens)
    assert a['headers'] != b['headers']
    assert a['headers'] == c['headers']


def test_clienthello_parser_keeps_order_not_random_or_key_bytes():
    def vec(b): return struct.pack("!H", len(b)) + b
    alpn = vec(b"\x02h2\x08http/1.1")
    exts = struct.pack("!HH", 16, len(alpn)) + alpn
    body = b"\x03\x03" + b"S" * 32 + b"\x00" + vec(b"\x13\x01\x13\x02") + b"\x01\x00" + vec(exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    wire = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    result = capture.parse_client_hello(wire)
    assert result["cipher_suites"] == [4865, 4866]
    assert result["extension_order"] == [16]
    assert result["alpn_offered"] == ["h2", "http/1.1"]
    assert "SSSS" not in capture.json.dumps(result)
    # Multiple TLS records, including a fragmented handshake.
    split = b'\x16\x03\x01'+struct.pack('!H',10)+hs[:10]+b'\x16\x03\x01'+struct.pack('!H',len(hs)-10)+hs[10:]
    assert capture.parse_client_hello(split) == result
    with pytest.raises(ValueError): capture.parse_client_hello(wire[:10])


def test_clean_environment_does_not_copy_parent(monkeypatch, tmp_path):
    monkeypatch.setenv("SECRET_FROM_PARENT", "secret")
    env = capture.clean_environment(tmp_path)
    assert "SECRET_FROM_PARENT" not in env
    assert "HTTP_PROXY" not in env
    assert env["HOME"].startswith(str(tmp_path))
    assert env["CODEX_HOME"].startswith(str(tmp_path))
    assert env["CLAUDE_CONFIG_DIR"].startswith(str(tmp_path))
    assert env["NODE_EXTRA_CA_CERTS"].endswith("ca.pem")
    assert env["CODEX_CA_CERTIFICATE"] == env["SSL_CERT_FILE"] == str(tmp_path / 'ca.pem')
    assert env['OPENAI_API_KEY'] and env['ANTHROPIC_API_KEY']
    assert "NODE_TLS_REJECT_UNAUTHORIZED" not in env


def test_namespace_guard_rejects_host_namespace(monkeypatch):
    monkeypatch.setattr(capture, "network_interfaces", lambda: ["lo", "eth0"])
    with pytest.raises(RuntimeError, match="loopback"):
        capture.require_isolation("net:[different]")


def test_h2_settings_windows_and_request_are_observed_not_invented():
    import h2.connection
    import h2.events
    client = h2.connection.H2Connection()
    client.initiate_connection()
    client.increment_flow_control_window(123456)
    client.send_headers(1,[(':method','POST'),(':scheme','https'),(':authority','127.0.0.1'),(':path','/v1/responses')])
    client.send_data(1,b'{}',end_stream=True)
    class FakeTLS:
        def __init__(self): self.data=client.data_to_send(); self.sent=b''
        def recv(self, _): data=self.data; self.data=b''; return data
        def sendall(self, data): self.sent+=data
    sink=object.__new__(capture.Sink)
    calls=[]
    def response(method,path,headers,body):
        calls.append((method,path,body))
        return 200,'text/event-stream',capture.sse('codex','offline')
    sink.response=response
    entry={}; tls=FakeTLS()
    sink.h2(tls,entry)
    assert entry['http_version']=='HTTP/2'
    assert {s['id']:s['value'] for s in entry['settings'][0]}[4]==65535
    assert entry['window_updates']==[{'stream_id':0,'delta':123456}]
    assert calls==[('POST','/v1/responses',b'{}')]
    events=client.receive_data(tls.sent)
    assert any(isinstance(event,h2.events.StreamEnded) for event in events)


def test_claude_command_uses_explicit_binary_override():
    binary = '/root/.local/share/claude/versions/2.1.357'
    cmd = capture.cli_command('claude','https://127.0.0.1:12345','default',binary=binary)
    assert cmd[0] == binary
    assert '--no-session-persistence' in cmd
    assert '--setting-sources' in cmd
    assert cmd[-1] == 'Reply OFFLINE_OK only. Do not use tools.'


def test_codex_command_uses_explicit_non_reserved_provider():
    # Runtime acceptance is established separately by the CLI fixture.
    cmd=capture.cli_command('codex','https://127.0.0.1:12345','default')
    assert 'model_provider="offline-baseline"' in cmd
    assert any('wire_api="responses"' in arg and 'supports_websockets=false' in arg for arg in cmd)
    assert not any('model_providers.openai=' in arg or 'model_providers.openai.' in arg for arg in cmd)


def test_turn_metadata_nested_allowlist_and_root_turn_links():
    thread = '019afb55-9058-7000-8000-000000000001'
    turn = '019afb55-9058-7000-8000-000000000002'
    metadata = json.dumps({'thread_id':thread, 'turn_id':turn, 'root_turn_id':turn,
                           'window_id':thread+':0', 'agent_name':'PRIVATE_AGENT_PATH',
                           'unknown':'SECRET_NESTED_VALUE'})
    body = {'client_metadata':{'thread_id':thread, 'turn_id':turn, 'root_turn_id':turn,
                              'x-codex-turn-metadata':metadata, 'unknown':'SECRET_BODY_VALUE'}}
    result = capture.project_request('POST','/v1/responses',[('x-codex-turn-metadata',metadata)],body)
    encoded = json.dumps(result)
    for secret in ('PRIVATE_AGENT_PATH','SECRET_NESTED_VALUE','SECRET_BODY_VALUE',thread,turn):
        assert secret not in encoded
    projected = json.loads(result['headers']['x-codex-turn-metadata'])
    assert 'unknown' not in projected
    assert projected['agent_name'] == '<redacted-agent-name>'
    assert projected['turn_id'] == projected['root_turn_id']
    assert projected['window_id'] == projected['thread_id']+':0'
    client = result['body']['client_metadata']
    assert client['root_turn_id'] == client['turn_id'] == projected['turn_id']
    assert client['x-codex-turn-metadata'] == result['headers']['x-codex-turn-metadata']
    assert result['identity_timestamps_unix_ms'][projected['thread_id']] == int(thread.replace('-', '')[:12],16)
    assert result['identity_timestamps_unix_ms'][projected['turn_id']] == int(turn.replace('-', '')[:12],16)
    for invalid in ('not-json','["SECRET"]'):
        bad = capture.project_request('POST','/v1/responses',[('x-codex-turn-metadata',invalid)],{})
        assert bad['headers']['x-codex-turn-metadata'] == '<unparsed-turn-metadata>'


def test_every_start_must_capture_a_successful_response():
    ok = {'exit_code':0,'timed_out':False,'output_contains_offline_ok':True,'request_indices':[0]}
    assert capture.capture_succeeded([{}],[],[ok])
    for change in ({'request_indices':[]},{'output_contains_offline_ok':False},
                   {'timed_out':True},{'exit_code':1}):
        assert not capture.capture_succeeded([{}],[],[ok,{**ok,**change}])
    assert not capture.capture_succeeded([],[],[ok])
    assert not capture.capture_succeeded([{}],['collector error'],[ok])


def test_automatic_inside_bootstrap_uses_clean_env_and_synthetic_cwd(monkeypatch,tmp_path):
    import types
    root = tmp_path/'new-capture'
    monkeypatch.setenv('SECRET_PARENT_VALUE','must-not-inherit')
    monkeypatch.setattr(capture.Path,'is_relative_to',lambda self,other: str(other)=='/opt')
    monkeypatch.setattr(capture.sys,'argv',['capture.py','--scratch',str(root),'--client','codex'])
    observed = {}
    def fake_run(command,**kwargs):
        observed.update(command=command,**kwargs)
        return types.SimpleNamespace(returncode=0)
    monkeypatch.setattr(capture.subprocess,'run',fake_run)
    assert capture.main() == 0
    assert observed['command'][:4] == ['/usr/bin/unshare','--user','--map-root-user','--net']
    assert '--inside' in observed['command'] and '--parent-net' in observed['command']
    assert observed['env'] == capture.clean_environment(root)
    assert 'SECRET_PARENT_VALUE' not in observed['env']
    assert observed['env']['CODEX_CA_CERTIFICATE'] == str(root/'ca.pem')
    assert observed['cwd'] == root/'empty-project' and observed['cwd'].is_dir()
    # The inside controller may prepare the same still-empty directories again.
    assert capture.prepare_scratch(root) == (observed['env'],observed['cwd'])
    (root/'codex-home'/'config.toml').write_text('synthetic nonempty config')
    with pytest.raises(RuntimeError,match='must be empty'):
        capture.prepare_scratch(root)


def test_claude_2_1_357_baseline_records_allowlisted_capture():
    baseline = Path(__file__).resolve().parents[2]/'docs/baselines/cli-2026-12-23/claude-code.json'
    capture = json.loads(baseline.read_text())
    assert capture['client'] == 'Claude Code'
    assert capture['version'] == '2.1.357'
    assert capture['conditions']['requests'] == capture['conditions']['connections'] == 2
    assert capture['conditions']['exit_code'] == 0 and not capture['conditions']['timed_out']
    assert capture['headers']['user-agent'] == 'claude-cli/2.1.357 (external, sdk-cli)'
    assert capture['headers']['x-stainless-package-version'] == '0.128.0'
    assert capture['headers']['x-stainless-runtime-version'] == 'v26.12.1'
    assert 'effort-2025-11-24' in capture['headers']['anthropic-beta']
    assert 'user_id' not in capture['body_shape']
    assert all(key not in capture for key in ('raw_body', 'messages', 'system', 'credentials'))

def test_runtime_baseline_fixtures_preserve_measured_identity_conditions():
    baseline = Path(__file__).resolve().parents[2]/'docs/baselines/cli-2026-11-16'
    codex = json.loads((baseline/'codex-exec.json').read_text())
    assert capture.capture_succeeded(codex['requests'],codex['collector_errors'],codex['runs'])
    assert len(codex['requests']) == len(codex['connections']) == len(codex['runs']) == 2
    installations = []
    for i,request in enumerate(codex['requests']):
        headers,body = request['headers'],request['body']
        client = body['client_metadata']
        turn = json.loads(headers['x-codex-turn-metadata'])
        assert (request['method'],request['path']) == ('POST','/v1/responses')
        assert headers['originator'] == 'codex_exec' and headers['user-agent'].startswith('codex_exec/0.169.0 ')
        assert headers['accept'] == 'text/event-stream' and body['stream'] is True
        assert headers['session-id'] == headers['thread-id'] == headers['x-client-request-id'] == body['prompt_cache_key']
        assert client['thread_id'] == client['session_id'] == headers['thread-id']
        assert client['turn_id'] == client['root_turn_id'] == turn['turn_id'] == turn['root_turn_id']
        assert headers['x-codex-window-id'] == client['x-codex-window-id'] == client['thread_id']+':0'
        assert client['x-codex-installation-id'] == turn['installation_id']
        clock = request['identity_timestamps_unix_ms']
        assert request['identity_shapes'][client['thread_id']] == 'uuid-v7'
        assert request['identity_shapes'][client['turn_id']] == 'uuid-v7'
        assert clock[client['thread_id']] <= clock[client['turn_id']] <= turn['turn_started_at_unix_ms']
        assert clock[client['root_turn_id']] == clock[client['turn_id']]
        assert client['x-codex-installation-id'] not in clock
        assert all(isinstance(value,str) for value in client.values())
        assert codex['runs'][i]['request_indices'] == codex['runs'][i]['connection_indices'] == [i]
        assert codex['connections'][i]['negotiated_alpn'] == 'h2'
        assert codex['connections'][i]['settings'][0] == [{'id':2,'value':0},{'id':4,'value':2097152},{'id':5,'value':16384},{'id':6,'value':16384}]
        assert codex['connections'][i]['window_updates'] == [{'stream_id':0,'delta':5177345}]
        assert not ({'authorization','x-api-key','cookie'} & headers.keys())
        installations.append(turn['installation_id'])
    assert installations[0] == installations[1]
    assert codex['requests'][0]['headers']['session-id'] != codex['requests'][1]['headers']['session-id']
    sonnet = json.loads((baseline/'claude-print-sonnet.json').read_text())
    haiku = json.loads((baseline/'claude-print-haiku.json').read_text())
    user_ids = [request['body']['metadata']['user_id'] for request in sonnet['requests']]
    assert user_ids[0]['device_id'] == user_ids[1]['device_id']
    assert user_ids[0]['session_id'] != user_ids[1]['session_id']
    for fixture in (sonnet,haiku):
        for request in fixture['requests']:
            assert request['body']['metadata']['user_id_wire_type'] == 'string'
            betas = request['headers']['anthropic-beta'].split(',')
            assert 'claude-code-20250219' in betas and 'redact-thinking-2026-02-12' not in betas
            assert request['body']['thinking']['display'] == 'omitted'
    assert haiku['requests'][0]['body']['thinking']['type'] == 'enabled'
    assert sonnet['requests'][0]['body']['thinking']['type'] == 'adaptive'
    assert sonnet['requests'][0]['body']['output_config'] == {'effort':'high'}
