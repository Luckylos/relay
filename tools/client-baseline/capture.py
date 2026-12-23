#!/usr/bin/env python3
"""Offline CLI -> local verified TLS collector. No production network or proxy.

Raw material stays in --scratch. Only project_request's allowlist is exportable.
Run from repository root; see README.md. No installation or global writes.
"""
import argparse
import ctypes
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

CODEX = Path('/usr/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex')
CLAUDE = Path('/root/.local/share/claude/versions/2.1.325')
SAFE_HEADERS = set('user-agent originator accept accept-encoding content-type content-encoding anthropic-version anthropic-beta anthropic-dangerous-direct-browser-access x-app x-stainless-lang x-stainless-package-version x-stainless-os x-stainless-arch x-stainless-runtime x-stainless-runtime-version x-stainless-retry-count x-stainless-timeout x-stainless-helper x-stainless-helper-method x-codex-beta-features'.split())
ID_HEADERS = set('session-id session_id thread-id thread_id x-client-request-id x-codex-window-id x-codex-installation-id x-codex-turn-metadata x-claude-code-session-id'.split())
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.I)
HEX64 = re.compile(r'\b[0-9a-f]{64}\b', re.I)
TURN_METADATA_FIELDS = set('installation_id session_id thread_id turn_id root_turn_id window_id window_number context_window_id request_kind history_initialization thread_source turn_trigger sandbox sandbox_mode auto_review_enabled node_repl_auto_review_required node_repl_disabled turn_started_at_unix_ms analytics_enabled model'.split())


def clean_environment(root):
    root = Path(root)
    return {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(root / 'home'),
            'XDG_CONFIG_HOME': str(root / 'xdg-config'), 'XDG_CACHE_HOME': str(root / 'xdg-cache'),
            'XDG_DATA_HOME': str(root / 'xdg-data'), 'CODEX_HOME': str(root / 'codex-home'),
            'CLAUDE_CONFIG_DIR': str(root / 'claude-config'), 'TMPDIR': str(root / 'tmp'),
            'LANG': 'C.UTF-8', 'TERM': 'dumb', 'NO_COLOR': '1',
            'DISABLE_AUTOUPDATER': '1', 'DISABLE_TELEMETRY': '1', 'DISABLE_ERROR_REPORTING': '1',
            'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1', 'DO_NOT_TRACK': '1',
            'OPENAI_API_KEY': 'sk-offline-baseline-not-a-real-key',
            'CODEX_API_KEY': 'sk-offline-baseline-not-a-real-key',
            'ANTHROPIC_API_KEY': 'sk-ant-offline-baseline-not-a-real-key',
            'SSL_CERT_FILE': str(root / 'ca.pem'), 'REQUESTS_CA_BUNDLE': str(root / 'ca.pem'),
            'NODE_EXTRA_CA_CERTS': str(root / 'ca.pem'), 'CODEX_CA_CERTIFICATE': str(root / 'ca.pem')}


def network_interfaces():
    return [name for _, name in socket.if_nameindex()]


def prepare_scratch(root):
    env = clean_environment(root)
    directories = [Path(env[k]) for k in ('HOME','XDG_CONFIG_HOME','XDG_CACHE_HOME','XDG_DATA_HOME','CODEX_HOME','CLAUDE_CONFIG_DIR','TMPDIR')]
    cwd = Path(root)/'empty-project'
    directories.append(cwd)
    allowed = {directory.name for directory in directories}
    if any(path.name not in allowed for path in Path(root).iterdir()):
        raise RuntimeError('scratch must contain only empty synthetic directories')
    for directory in directories:
        directory.mkdir(mode=0o700, exist_ok=True)
        if any(directory.iterdir()):
            raise RuntimeError('scratch configuration and cwd must be empty before capture')
    return env, cwd


def require_isolation(parent_net):
    if os.readlink('/proc/self/ns/net') == parent_net or network_interfaces() != ['lo']:
        raise RuntimeError('must run in a new network namespace with loopback only')
    try:
        route_output = subprocess.check_output(['/usr/sbin/ip', '-j', 'route', 'show'])
        links = json.loads(route_output)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        raise RuntimeError('cannot verify empty namespace routing table') from exc
    if links:
        raise RuntimeError('isolated namespace unexpectedly has routes')


def parse_client_hello(wire):
    """Ordered public handshake parameters, deliberately not random/session/key bytes."""
    hs = b''
    p = 0
    while p + 5 <= len(wire):
        typ, n = wire[p], int.from_bytes(wire[p+3:p+5], 'big')
        if p + 5 + n > len(wire): break
        if typ == 22: hs += wire[p+5:p+5+n]
        p += 5+n
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], 'big'): break
    if len(hs) < 4 or hs[0] != 1 or len(hs) < 4 + int.from_bytes(hs[1:4], 'big'):
        raise ValueError('incomplete ClientHello')
    b = hs[4:4+int.from_bytes(hs[1:4], 'big')]
    out = {'legacy_version': int.from_bytes(b[:2], 'big')}
    p = 34
    p += 1 + b[p]
    n = int.from_bytes(b[p:p+2], 'big'); p += 2
    out['cipher_suites'] = [int.from_bytes(b[i:i+2], 'big') for i in range(p, p+n, 2)]
    p += n; p += 1 + b[p]
    n = int.from_bytes(b[p:p+2], 'big'); p += 2
    end = p+n
    out['extension_order'] = []
    while p+4 <= end:
        typ, n = struct.unpack('!HH', b[p:p+4]); p += 4
        value = b[p:p+n]; p += n
        out['extension_order'].append(typ)
        if typ in (10, 13):
            out[{10:'supported_groups',13:'signature_algorithms'}[typ]] = [int.from_bytes(value[i:i+2], 'big') for i in range(2, len(value), 2)]
        elif typ == 43:
            out['supported_versions'] = [int.from_bytes(value[i:i+2], 'big') for i in range(1, len(value), 2)]
        elif typ == 16:
            q = 2; protocols = []
            while q < len(value):
                size = value[q]; q += 1
                protocols.append(value[q:q+size].decode('ascii')); q += size
            out['alpn_offered'] = protocols
        elif typ == 0:
            out['sni_present'] = True
        elif typ == 51:
            q = 2; shares = []
            while q+4 <= len(value):
                group, size = struct.unpack('!HH', value[q:q+4]); q += 4+size
                shares.append({'group':group,'key_length':size})
            out['key_shares'] = shares
    out.setdefault('alpn_offered', [])
    out.setdefault('sni_present', False)
    return out


def project_request(method, path, headers, body, identity_tokens=None):
    ids = identity_tokens if identity_tokens is not None else {}
    shapes = {}
    uuid7_times = {}
    def scrub(value):
        def token(m):
            raw = m.group(0)
            if raw not in ids: ids[raw] = '<id-%d>' % (len(ids)+1)
            shapes[ids[raw]] = ('hex64' if len(raw)==64 else 'uuid-v'+raw[14])
            if len(raw) == 36 and raw[14] == '7':
                # Preserve the UUIDv7 48-bit clock, never the raw random bits.
                uuid7_times[ids[raw]] = int(raw.replace('-', '')[:12], 16)
            return ids[raw]
        if isinstance(value, str): return HEX64.sub(token, UUID.sub(token, value))
        if isinstance(value, dict): return {k:scrub(v) for k,v in value.items()}
        if isinstance(value, list): return [scrub(v) for v in value]
        return value
    def turn_metadata(value):
        # This header/body field is itself JSON text, not an unrestricted safe
        # string. Filter nested keys before scrubbing; never export agent paths.
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return '<unparsed-turn-metadata>'
        if not isinstance(parsed, dict):
            return '<unparsed-turn-metadata>'
        projected = {k:scrub(v) for k,v in parsed.items() if k in TURN_METADATA_FIELDS}
        if 'agent_name' in parsed:
            projected['agent_name'] = '<redacted-agent-name>'
        return json.dumps(projected, separators=(',', ':'), ensure_ascii=True)
    def header_value(key, value):
        return turn_metadata(value) if key == 'x-codex-turn-metadata' else scrub(value)
    headers = [(k.lower(),v) for k,v in headers]
    result = {'method': method, 'path': path, 'header_names': [k for k,_ in headers],
              'headers': {k:header_value(k,v) for k,v in headers if k in SAFE_HEADERS or k in ID_HEADERS}}
    out = {'keys': sorted(body)}
    for k in ('model','stream','max_tokens','temperature','store','parallel_tool_calls','tool_choice',
              'thinking','output_config','context_management','reasoning','text','include','service_tier','prompt_cache_retention'):
        if k in body: out[k] = scrub(body[k])
    if 'prompt_cache_key' in body: out['prompt_cache_key'] = scrub(body['prompt_cache_key'])
    if isinstance(body.get('client_metadata'), dict):
        allowed = set('x-codex-installation-id x-codex-turn-metadata x-codex-window-id thread_id turn_id root_turn_id session_id'.split())
        out['client_metadata_keys'] = sorted(body['client_metadata'])
        out['client_metadata'] = {k:header_value(k,v) for k,v in body['client_metadata'].items() if k in allowed}
    if isinstance(body.get('metadata'), dict):
        out['metadata'] = {'keys': sorted(body['metadata'])}
        user = body['metadata'].get('user_id')
        if isinstance(user, str):
            try: user = json.loads(user)
            except ValueError: pass
            if isinstance(user, dict):
                user = {k:v for k,v in user.items() if k in ('device_id','account_uuid','session_id')}
            out['metadata']['user_id'] = scrub(user)
            out['metadata']['user_id_wire_type'] = 'string'
    system = body.get('system', [])
    if isinstance(system, str): system = [{'text':system}]
    out['attribution'] = [scrub(b['text']) for b in system if isinstance(b, dict) and isinstance(b.get('text'), str) and b['text'].startswith('x-anthropic-billing-header:')]
    for key in ('system','messages','input','instructions','tools'):
        if key in body:
            v = body[key]
            out[key + '_shape'] = {'type':type(v).__name__, 'length':len(v) if isinstance(v,(list,str)) else None}
            if key == 'tools' and isinstance(v, list):
                out['tool_types'] = [t.get('type','function') for t in v if isinstance(t,dict)]
    result['body'] = out
    result['identity_shapes'] = shapes
    if uuid7_times:
        result['identity_timestamps_unix_ms'] = uuid7_times
    return result


def make_ca(root):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    now = datetime.datetime.now(datetime.timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Offline baseline private CA')])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=2)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(key,hashes.SHA256()))
    server_key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])).issuer_name(name).public_key(server_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=2)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False).sign(key,hashes.SHA256()))
    (root/'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (root/'server.pem').write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (root/'server-key.pem').write_bytes(server_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    os.chmod(root/'server-key.pem',0o600)
    return ca.fingerprint(hashes.SHA256()).hex()


def sse(client, model):
    if client == 'claude':
        events = [('message_start', {'type':'message_start','message':{'id':'msg_offline','type':'message','role':'assistant','content':[],'model':model,'stop_reason':None,'stop_sequence':None,'usage':{'input_tokens':1,'output_tokens':0}}}),
                  ('content_block_start',{'type':'content_block_start','index':0,'content_block':{'type':'text','text':''}}),
                  ('content_block_delta',{'type':'content_block_delta','index':0,'delta':{'type':'text_delta','text':'OFFLINE_OK'}}),
                  ('content_block_stop',{'type':'content_block_stop','index':0}),
                  ('message_delta',{'type':'message_delta','delta':{'stop_reason':'end_turn','stop_sequence':None},'usage':{'output_tokens':1}}),
                  ('message_stop',{'type':'message_stop'})]
    else:
        item = {'id':'msg_offline','type':'message','status':'completed','role':'assistant','content':[{'type':'output_text','text':'OFFLINE_OK','annotations':[]}]}
        response = {'id':'resp_offline','object':'response','created_at':0,'status':'completed','model':model,'output':[item],'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}
        events = [('response.created',{'type':'response.created','response':dict(response,status='in_progress',output=[])}),
                  ('response.output_item.added',{'type':'response.output_item.added','output_index':0,'item':dict(item,status='in_progress',content=[])}),
                  ('response.content_part.added',{'type':'response.content_part.added','item_id':'msg_offline','output_index':0,'content_index':0,'part':{'type':'output_text','text':'','annotations':[]}}),
                  ('response.output_text.delta',{'type':'response.output_text.delta','item_id':'msg_offline','output_index':0,'content_index':0,'delta':'OFFLINE_OK'}),
                  ('response.output_item.done',{'type':'response.output_item.done','output_index':0,'item':item}),
                  ('response.completed',{'type':'response.completed','response':response})]
    return ''.join('event: %s\ndata: %s\n\n' % (name,json.dumps(data)) for name,data in events).encode()


class Sink:
    def __init__(self, root, client, mode, protocols):
        self.root,self.client,self.mode = root,client,mode
        self.requests,self.connections,self.errors = [],[],[]
        self.identity_tokens = {}
        self.stop = False
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(root/'server.pem',root/'server-key.pem')
        self.ctx.set_alpn_protocols(protocols)
        self.sock = socket.socket(); self.sock.bind(('127.0.0.1',0)); self.sock.listen(16); self.sock.settimeout(.3)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.serve,daemon=True)

    def serve(self):
        while not self.stop:
            try: conn,_ = self.sock.accept()
            except socket.timeout: continue
            threading.Thread(target=self.connection,args=(conn,),daemon=True).start()

    def response(self, method, path, headers, raw):
        index = len(self.requests)
        (self.root / ('request-%d.bin' % index)).write_bytes(raw)
        try:
            enc = dict(headers).get('content-encoding')
            if enc == 'gzip':
                import gzip
                raw = gzip.decompress(raw)
            elif enc == 'zstd':
                lib = ctypes.CDLL('libzstd.so.1')
                lib.ZSTD_decompress.restype = ctypes.c_size_t
                dest = ctypes.create_string_buffer(16*1024*1024)
                size = lib.ZSTD_decompress(dest,len(dest),raw,len(raw))
                if size > len(dest): raise ValueError('zstd decompression failed')
                raw = dest.raw[:size]
            body = json.loads(raw) if raw else {}
            self.requests.append(project_request(method,path,headers,body,self.identity_tokens))
            (self.root / ('raw-request-%d.json' % index)).write_text(json.dumps({'headers':headers,'body':body},indent=2))
        except Exception as exc:
            self.errors.append('request decode: '+str(exc)); body = {}
        if self.mode == 'error':
            return 400, 'application/json', json.dumps({'type':'error','error':{'type':'invalid_request_error','message':'offline synthetic error'}}).encode()
        if 'count_tokens' in path:
            return 200,'application/json',b'{"input_tokens":1}'
        return 200,'text/event-stream',sse(self.client,body.get('model','offline'))

    def connection(self, conn):
        conn.settimeout(12)
        try:
            hello = None
            for _ in range(100):
                wire = conn.recv(65535,socket.MSG_PEEK)
                try: hello = parse_client_hello(wire); break
                except ValueError: time.sleep(.01)
            if hello is None: raise ValueError('ClientHello not available')
            index = len(self.connections)
            (self.root / ('clienthello-%d.bin' % index)).write_bytes(wire)
            entry = {'client_hello':hello}; self.connections.append(entry)
            with self.ctx.wrap_socket(conn,server_side=True) as tls:
                entry.update({'negotiated_alpn':tls.selected_alpn_protocol(),'tls_version':tls.version(),'cipher':tls.cipher()[0]})
                if tls.selected_alpn_protocol() == 'h2': self.h2(tls,entry)
                else: self.h1(tls,entry)
        except Exception as exc:
            self.errors.append(type(exc).__name__+': '+str(exc))
            conn.close()

    def h1(self, tls, entry):
        entry['http_version'] = 'HTTP/1.1'
        stream = tls.makefile('rb')
        line = stream.readline().decode().strip()
        if not line: return
        method,path,_ = line.split(' ',2)
        headers=[]
        while True:
            line = stream.readline()
            if line == b'\r\n': break
            if not line: raise ValueError('truncated HTTP headers')
            k,v = line.decode().split(':',1); headers.append((k.lower(),v.strip()))
        values=dict(headers)
        if values.get('transfer-encoding') == 'chunked':
            body=b''
            while True:
                try:
                    n=int(stream.readline().strip().split(b';')[0],16)
                except ValueError as exc:
                    raise ValueError('invalid HTTP chunk length') from exc
                if not n: stream.readline(); break
                body+=stream.read(n); stream.read(2)
        else:
            try:
                length=int(values.get('content-length','0'))
            except ValueError as exc:
                raise ValueError('invalid HTTP Content-Length') from exc
            if not 0 <= length <= 16*1024*1024:
                raise ValueError('HTTP body exceeds local collection limit')
            body=stream.read(length)
        status,ctype,response=self.response(method,path,headers,body)
        tls.sendall(('HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % (status,'OK' if status==200 else 'Bad Request',ctype,len(response))).encode()+response)

    def h2(self, tls, entry):
        import h2.connection
        import h2.config
        import h2.events
        h = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False,header_encoding='utf-8'))
        h.initiate_connection(); tls.sendall(h.data_to_send())
        streams={}; entry['http_version']='HTTP/2'; entry['settings']=[]; entry['window_updates']=[]
        while True:
            data=tls.recv(65535)
            if not data: return
            for event in h.receive_data(data):
                if isinstance(event,h2.events.RemoteSettingsChanged):
                    entry['settings'].append([{'id':k,'value':v.new_value} for k,v in event.changed_settings.items()])
                elif isinstance(event,h2.events.WindowUpdated): entry['window_updates'].append({'stream_id':event.stream_id,'delta':event.delta})
                elif isinstance(event,h2.events.RequestReceived): streams[event.stream_id]=[event.headers,b'']
                elif isinstance(event,h2.events.DataReceived):
                    streams[event.stream_id][1]+=event.data
                    h.acknowledge_received_data(event.flow_controlled_length,event.stream_id)
                elif isinstance(event,h2.events.StreamEnded):
                    headers,raw=streams.pop(event.stream_id); values=dict(headers)
                    status,ctype,response=self.response(values[':method'],values[':path'],headers,raw)
                    h.send_headers(event.stream_id,[(':status',str(status)),('content-type',ctype),('content-length',str(len(response)))])
                    h.send_data(event.stream_id,response,end_stream=True)
            tls.sendall(h.data_to_send())


def cli_command(client, url, variant, binary=None):
    if client == 'codex':
        return ['/usr/bin/codex','exec','--skip-git-repo-check','--ephemeral','--ignore-user-config','--ignore-rules',
                '-c','check_for_update_on_startup=false','-c','analytics.enabled=false','-c','feedback.enabled=false',
                '-c','model_provider="offline-baseline"',
                '-c','model_providers.offline-baseline={name="Offline baseline",base_url="'+url+'/v1",env_key="OPENAI_API_KEY",wire_api="responses",supports_websockets=false}',
                '-m','gpt-5.4','--json',
                'Reply OFFLINE_OK only. Do not use tools.']
    args = [str(binary or CLAUDE),'-p','--no-session-persistence','--settings','{}','--setting-sources','',
            '--strict-mcp-config','--mcp-config','{"mcpServers":{}}','--disable-slash-commands','--tools','',
            '--model', 'claude-haiku-4-5-20251001' if variant == 'haiku' else 'claude-sonnet-4-6', '--output-format','json']
    return args+['Reply OFFLINE_OK only. Do not use tools.']


def capture_succeeded(requests, errors, runs):
    return bool(requests) and not errors and bool(runs) and all(
        run['exit_code'] == 0 and not run['timed_out'] and
        run['output_contains_offline_ok'] and run['request_indices'] for run in runs)

def inside(args):
    root=Path(args.scratch).resolve()
    require_isolation(args.parent_net)
    subprocess.run(['/usr/sbin/ip','link','set','lo','up'],check=True)
    env,cwd=prepare_scratch(root)
    if dict(os.environ) != env:
        raise RuntimeError('--inside must use the automatically constructed clean environment')
    fingerprint=make_ca(root)
    sink=Sink(root,args.client,args.mode,args.alpn.split(',')); sink.thread.start()
    url='https://127.0.0.1:'+str(sink.port)
    env['ANTHROPIC_BASE_URL']=url
    env['OPENAI_BASE_URL']=url+'/v1'
    env['CODEX_CA_CERTIFICATE']=str(root/'ca.pem')
    cmd=cli_command(args.client,url,args.variant,args.claude_binary)
    (root/'command.json').write_text(json.dumps(cmd,indent=2))
    runs=[]
    for run_index in range(args.repeat):
        first_request, first_connection = len(sink.requests), len(sink.connections)
        stdout=root/('stdout-%d.txt' % run_index)
        stderr=root/('stderr-%d.txt' % run_index)
        with stdout.open('wb') as out, stderr.open('wb') as err:
            proc=subprocess.Popen(cmd,cwd=cwd,env=env,stdout=out,stderr=err,start_new_session=True,stdin=subprocess.DEVNULL)
            timed_out=False
            try: code=proc.wait(timeout=args.timeout)
            except subprocess.TimeoutExpired:
                timed_out=True; os.killpg(proc.pid,signal.SIGTERM)
                try: code=proc.wait(timeout=5)
                except subprocess.TimeoutExpired: os.killpg(proc.pid,signal.SIGKILL); code=proc.wait()
        runs.append({'exit_code':code,'timed_out':timed_out,'output_contains_offline_ok':'OFFLINE_OK' in stdout.read_text(errors='replace'),
                     'request_indices':list(range(first_request,len(sink.requests))),
                     'connection_indices':list(range(first_connection,len(sink.connections)))})
    time.sleep(.5); sink.stop=True; sink.thread.join(timeout=2)
    binary = CODEX if args.client=='codex' else Path(args.claude_binary)
    manifest={'schema_version':1,'client':args.client,'version':'0.169.0' if args.client=='codex' else binary.name,
              'binary_path':str(binary),'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
              'platform':{'system':platform.system(),'machine':platform.machine(),'kernel':platform.release(),'libc':platform.libc_ver()},
              'collected_at_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'evidence':'controlled-runtime-capture','mode':'local-gateway','scenario':args.variant,'response_mode':args.mode,
              'authentication':'explicit synthetic API key; no OAuth/subscription identity',
              'isolation':{'new_user_net_namespace':True,'interfaces':network_interfaces(),'routes':[],'empty_environment':True,'synthetic_cwd':True,'fake_credentials':True},
              'tls_conditions':{'endpoint':'https://127.0.0.1:<ephemeral-port>','sni':'IP literal; no SNI expected','server':'Python '+platform.python_version()+' / '+ssl.OPENSSL_VERSION,'server_alpn':args.alpn.split(','),'private_ca_sha256':fingerprint,'verification_disabled':False,'trust_env':[name for name in ('SSL_CERT_FILE','REQUESTS_CA_BUNDLE','NODE_EXTRA_CA_CERTS','CODEX_CA_CERTIFICATE') if name in env],'minimum_server_tls':'TLSv1.2','server_cipher_policy':'Python SSLContext defaults; TLS1.3 enabled'},
              'launch':{'argv':[arg.replace(url,'https://127.0.0.1:<ephemeral-port>') for arg in cmd],
                        'mode':'exec' if args.client=='codex' else 'print','stdin':'DEVNULL','stdout':'pipe/file; not a terminal',
                        'same_scratch_config_across_repeats':True},
              'runs':runs,
              'exit_code':code,'timed_out':timed_out,'output_contains_offline_ok':all(run['output_contains_offline_ok'] for run in runs),
              'requests':sink.requests,'connections':sink.connections,'collector_errors':sink.errors,
              'limitations':['Custom endpoint/API-key local-gateway behavior only; no real upstream validation','No OAuth/login; no tools executed; no external network','Body is allowlisted identity projection, not full raw request','No relay transport measurement in this acquisition stage']}
    (root/'sanitized.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'scratch':str(root),'requests':len(sink.requests),'connections':len(sink.connections),'exit_code':code,'timed_out':timed_out,'errors':sink.errors}))
    return 0 if capture_succeeded(sink.requests,sink.errors,runs) else 1


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scratch',required=True,help='new directory below /opt, outside repository')
    parser.add_argument('--client',choices=['codex','claude'],required=True)
    parser.add_argument('--claude-binary',default=str(CLAUDE),help='Claude native binary; defaults to the pinned baseline')
    parser.add_argument('--mode',choices=['error','sse'],default='sse')
    parser.add_argument('--variant',choices=['default','haiku'],default='default')
    parser.add_argument('--alpn',default='h2,http/1.1')
    parser.add_argument('--repeat',type=int,choices=[1,2],default=1,help='one or two invocations sharing only this fresh scratch config')
    parser.add_argument('--timeout',type=int,default=45)
    parser.add_argument('--inside',action='store_true',help=argparse.SUPPRESS)
    parser.add_argument('--parent-net',help=argparse.SUPPRESS)
    args=parser.parse_args()
    if args.inside: return inside(args)
    root=Path(args.scratch).resolve(); repo=Path(__file__).resolve().parents[2]
    if not root.is_relative_to('/opt') or root.is_relative_to(repo): parser.error('scratch must be outside repository below /opt')
    root.mkdir(mode=0o700,parents=False,exist_ok=False)
    env,cwd=prepare_scratch(root)
    cmd=['/usr/bin/unshare','--user','--map-root-user','--net',sys.executable,str(Path(__file__).resolve()),*sys.argv[1:],'--inside','--parent-net',os.readlink('/proc/self/ns/net')]
    return subprocess.run(cmd,env=env,cwd=cwd).returncode


if __name__ == '__main__':
    sys.exit(main())
