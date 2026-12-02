"""The public bootstrap must fail before execution without a valid cloud grant and authentic artifact."""
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'setup.sh' if (ROOT / 'setup.sh').exists() else ROOT / 'setup_desktop_vm.sh'
SOURCE = SCRIPT.read_text().split("<<'STUDIO_BOOTSTRAP_PYTHON'\n", 1)[1].rsplit('\nSTUDIO_BOOTSTRAP_PYTHON', 1)[0]
client = ModuleType('studio_bootstrap_tests')
exec(compile(SOURCE, str(SCRIPT), 'exec'), client.__dict__)


def package():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w') as archive:
        archive.writestr('Studio/desktop_setup.py', 'raise AssertionError("Never execute unverified code")\n')
    plain = output.getvalue();release = hashlib.sha256(plain).hexdigest()
    key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    payload = AESGCM(key).encrypt(nonce, plain, b'StudioDesktopInstaller-v1\0' + release.encode())
    metadata = {'format': 1, 'release': release, 'plain_bytes': len(plain), 'cipher_bytes': len(payload),
                'cipher_sha256': hashlib.sha256(payload).hexdigest(), 'nonce': base64.b64encode(nonce).decode(), 'device_id': 7}
    return plain, payload, metadata, {'key': base64.b64encode(key).decode(), 'release': release}


class BootstrapTests(unittest.TestCase):
    def test_shell_syntax(self):
        self.assertEqual(subprocess.run(['bash', '-n', str(SCRIPT)], capture_output=True).returncode, 0)

    def test_root_installs_dependencies_without_sudo(self):
        with patch.object(client.os, 'geteuid', return_value=0), patch.object(client, 'run') as command:
            client.install_dependencies(12, True)
        calls = [call.args[0] for call in command.call_args_list]
        self.assertEqual(calls[0], ['apt-get', 'update'])
        self.assertTrue(all('sudo' not in args for args in calls))
        self.assertIn('pamtester', calls[-1])
        self.assertIn('libglib2.0-bin', calls[-1])

    def test_regular_user_still_uses_sudo(self):
        with patch.object(client.os, 'geteuid', return_value=1000), patch.object(client, 'run') as command:
            client.install_dependencies(13, True)
        calls = [call.args[0] for call in command.call_args_list]
        self.assertEqual(calls[0], ['sudo', '-v'])
        self.assertTrue(all(args[0] == 'sudo' for args in calls))
        self.assertIn('libasound2t64', calls[-1])

    def test_root_session_requires_a_desktop_owned_by_the_same_identity(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {'DISPLAY': ':71'}):
            proc = Path(directory)
            desktop = proc / '123';desktop.mkdir()
            (desktop/'comm').write_text('xfce4-session\n')
            (desktop/'environ').write_bytes(b'DISPLAY=:71\0DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/test/bus\0')
            self.assertEqual(client.root_desktop_environment(proc, uid=os.getuid())['DISPLAY'], ':71')
            with self.assertRaises(client.SetupError):
                client.root_desktop_environment(proc, uid=os.getuid()+1)
            with patch.dict(os.environ, {'DISPLAY': ':72'}), self.assertRaises(client.SetupError):
                client.root_desktop_environment(proc, uid=os.getuid())

    def test_ambiguous_graphical_sessions_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {'DISPLAY': ':71'}):
            proc=Path(directory)
            for ident,display in [('123', ':71'),('456', ':72')]:
                desktop=proc/ident;desktop.mkdir()
                (desktop/'comm').write_text('xfce4-session\n')
                (desktop/'environ').write_bytes(('DISPLAY='+display+'\0').encode())
            with self.assertRaises(client.SetupError):client.root_desktop_environment(proc,uid=os.getuid())

    def test_default_x11_screen_aliases_refer_to_the_same_desktop(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {'DISPLAY': ':71.0'}):
            proc=Path(directory);desktop=proc/'123';desktop.mkdir()
            (desktop/'comm').write_text('xfce4-session\n')
            (desktop/'environ').write_bytes(b'DISPLAY=:71\0')
            self.assertEqual(client.root_desktop_environment(proc,uid=os.getuid())['DISPLAY'],':71')
            for other in (':72',':71.1','localhost:71','example.test:71'):
                with patch.dict(os.environ,{'DISPLAY':other}),self.assertRaises(client.SetupError):
                    client.root_desktop_environment(proc,uid=os.getuid())

    def test_inherited_home_is_replaced_only_after_verifying_desktop_identity(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {'DISPLAY': ':71', 'HOME': '/other-account', 'XDG_DATA_HOME': '/other-account/data'}):
            proc=Path(directory);desktop=proc/'123';desktop.mkdir()
            (desktop/'comm').write_text('xfce4-session\n')
            (desktop/'environ').write_bytes(b'DISPLAY=:71\0')
            environment=client.root_desktop_environment(proc,uid=os.getuid())
            expected=Path(client.pwd.getpwuid(os.getuid()).pw_dir)
            self.assertEqual(environment['HOME'],str(expected))
            self.assertEqual(environment['XDG_DATA_HOME'],str(expected/'.local/share'))
            self.assertEqual(os.environ['HOME'],'/other-account')
            with self.assertRaises(client.SetupError):client.root_desktop_environment(proc,uid=os.getuid()+1)

    def test_missing_terminal_display_uses_the_unique_desktop_of_the_same_user(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {'DISPLAY': ''}):
            proc=Path(directory);desktop=proc/'123';desktop.mkdir()
            (desktop/'comm').write_text('xfce4-session\n')
            (desktop/'environ').write_bytes(b'DISPLAY=:71\0')
            self.assertEqual(client.root_desktop_environment(proc,uid=os.getuid())['DISPLAY'],':71')

    def test_root_autologin_keeps_account_checks_and_is_restricted_to_root(self):
        original='# Original distro policy\nauth required pam_succeed_if.so user != root quiet_success\nauth required pam_permit.so\n@include common-account\n@include common-session\n'
        profile=client.root_autologin_profile(original)
        self.assertIn('auth requisite pam_succeed_if.so user = root quiet_success', profile)
        self.assertNotIn('user != root', profile)
        self.assertIn('@include common-account',profile)
        self.assertIn('@include common-session',profile)
        self.assertIn('user != root',original)

    def test_root_autologin_does_not_remove_an_unrecognized_pam_rule(self):
        original='auth [success=1 default=bad] pam_succeed_if.so user != root\n'
        with self.assertRaises(client.SetupError):client.root_autologin_profile(original)

    def test_existing_unrestricted_pam_template_is_still_scoped_to_root(self):
        profile=client.root_autologin_profile('auth required pam_permit.so\n@include common-account\n')
        self.assertIn('auth requisite pam_succeed_if.so user = root quiet_success',profile)

    def test_unprivileged_user_cannot_configure_root_autologin(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(client.os,'geteuid',return_value=1000), \
             patch.object(client,'install_system_file') as install,self.assertRaises(client.SetupError):
            client.configure_system(SimpleNamespace(skip_autologin=False), 'root', Path(directory))
        install.assert_not_called()

    def test_regular_autologin_does_not_change_pam_configuration(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(client,'install_system_file') as install:
            client.configure_system(SimpleNamespace(skip_autologin=False,skip_idle=True,skip_ssh=True),'studio',Path(directory))
            self.assertEqual(install.call_args.args[1],'/etc/lightdm/lightdm.conf.d/60-studio-autologin.conf')
            self.assertNotIn('pam-autologin-service',install.call_args.args[0].read_text())

    def test_https_is_required_and_no_credentials_can_be_hidden_in_url(self):
        for url in ['http://cloud.test', 'https://name:password@cloud.test', 'https://cloud.test/path', 'https://cloud.test?token=x', 'https://cloud.test#fragment']:
            with self.subTest(url=url), self.assertRaises(client.SetupError):client.Cloud(url)
        client.Cloud('https://cloud.test')

    def test_transport_does_not_use_system_proxy_for_keys_or_packages(self):
        with patch.object(client.urllib.request, 'build_opener') as build:
            client.Cloud('https://cloud.test')
        handlers = build.call_args.args
        self.assertEqual(handlers[0].proxies, {})
        self.assertTrue(handlers[1]._context.check_hostname)

    def test_interrupted_archive_is_resumed_from_saved_bytes(self):
        payload=package()[1];requests=[]
        class Archive(BaseHTTPRequestHandler):
            def do_GET(self):
                value=self.headers.get('Range');requests.append(value)
                offset=int(value.removeprefix('bytes=').removesuffix('-')) if value else 0
                self.send_response(206 if offset else 200)
                if offset:self.send_header('Content-Range',f'bytes {offset}-{len(payload)-1}/{len(payload)}')
                self.send_header('Content-Length',str(len(payload)-offset));self.end_headers()
                # The first response closes early despite advertising the full body.
                self.wfile.write(payload[offset:] if offset else payload[:50]);self.wfile.flush()
                self.close_connection=True
            def log_message(self,*_):pass
        server=HTTPServer(('127.0.0.1',0),Archive);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory,patch.object(client.time,'sleep'):
                root=Path(directory);cloud=client.Cloud('https://cloud.test');cloud.base_url=f'http://127.0.0.1:{server.server_port}'
                metadata={'release':'a'*64,'cipher_bytes':len(payload),'cipher_sha256':hashlib.sha256(payload).hexdigest()}
                cloud.download(metadata,'fake-device-token',root/'archive.enc',cache=root/'cache')
                self.assertEqual((root/'archive.enc').read_bytes(),payload)
                self.assertEqual(requests,[None,'bytes=50-'])
                self.assertEqual((root/'cache'/('a'*64+'.enc')).stat().st_mode&0o777,0o600)
                # A verified complete cache never opens the network a second time.
                cloud.opener=Mock();cloud.download(metadata,'fake-device-token',root/'second.enc',cache=root/'cache')
                cloud.opener.open.assert_not_called();self.assertEqual((root/'second.enc').read_bytes(),payload)
        finally:server.shutdown();server.server_close();thread.join(timeout=2)

    def test_wrong_range_is_rejected_before_combining_or_executing_a_package(self):
        payload=package()[1]
        response=io.BytesIO(payload);response.status=206;response.headers={'Content-Range':f'bytes 0-{len(payload)-1}/{len(payload)}'}
        opener=Mock();opener.open.return_value=response
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);cache=root/'cache';cache.mkdir();partial=cache/('a'*64+'.partial');partial.write_bytes(payload[:50])
            metadata={'release':'a'*64,'cipher_bytes':len(payload),'cipher_sha256':hashlib.sha256(payload).hexdigest()}
            with self.assertRaises(client.SetupError):client.Cloud('https://cloud.test',opener=opener).download(metadata,'fake-token',root/'archive.enc',cache=cache)
            self.assertFalse((root/'archive.enc').exists());self.assertEqual(partial.read_bytes(),payload[:50])

    def test_a_server_ignoring_range_restarts_without_appending_mixed_bytes(self):
        payload=package()[1];response=io.BytesIO(payload);response.status=200;response.headers={}
        opener=Mock();opener.open.return_value=response
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);cache=root/'cache';cache.mkdir();(cache/('a'*64+'.partial')).write_bytes(b'wrong-old-prefix')
            metadata={'release':'a'*64,'cipher_bytes':len(payload),'cipher_sha256':hashlib.sha256(payload).hexdigest()}
            client.Cloud('https://cloud.test',opener=opener).download(metadata,'fake-token',root/'archive.enc',cache=cache)
            self.assertEqual((root/'archive.enc').read_bytes(),payload)

    def test_certificate_failure_is_reported_without_retries_or_secret_details(self):
        secret='private-data-not-for-logs'
        opener=Mock();opener.open.side_effect=urllib.error.URLError(client.ssl.SSLCertVerificationError(secret))
        with self.assertRaises(client.SetupError) as caught:client.Cloud('https://cloud.test',opener=opener).request('health')
        self.assertIn('сертификат',str(caught.exception));self.assertNotIn(secret,str(caught.exception));self.assertEqual(opener.open.call_count,1)

    def test_cloud_redirect_cannot_forward_device_credentials(self):
        received = []
        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                received.append(self.path)
                self.send_response(302)
                self.send_header('Location', '/capture-device-token')
                self.end_headers()
            def log_message(self, *_):
                pass
        server = HTTPServer(('127.0.0.1', 0), Redirect)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cloud = client.Cloud('https://cloud.test')
            # Use loopback HTTP only in this test to exercise urllib's redirect transport.
            cloud.base_url = 'http://127.0.0.1:' + str(server.server_port)
            with self.assertRaises(client.SetupError):
                cloud.request('desktop-device/installer', token='test-private-device-token')
            self.assertEqual(received, ['/api/desktop-device/installer'])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_valid_package_is_verified_before_extracting_any_application_code(self):
        plain, payload, metadata, key = package()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);encrypted=root/'package.enc';encrypted.write_bytes(payload)
            client.validate_metadata(metadata)
            client.decrypt_package(metadata, key, encrypted, root/'clear.zip')
            target = client.unpack_package(root/'clear.zip', root/'unpacked')
            self.assertEqual((root/'clear.zip').read_bytes(), plain)
            self.assertEqual((root/'clear.zip').stat().st_mode & 0o777, 0o600)
            self.assertIn('Never execute', (target/'desktop_setup.py').read_text())

    def test_modified_ciphertext_cannot_produce_a_plain_package(self):
        _, payload, metadata, key = package()
        damaged=payload[:-1]+bytes([payload[-1]^1])
        metadata['cipher_sha256']=hashlib.sha256(damaged).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);encrypted=root/'package.enc';encrypted.write_bytes(damaged)
            with self.assertRaises(client.SetupError):client.decrypt_package(metadata,key,encrypted,root/'clear.zip')
            self.assertFalse((root/'clear.zip').exists())

    def test_wrong_key_and_wrong_release_cannot_decrypt_package(self):
        _,payload,metadata,key=package()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);encrypted=root/'package.enc';encrypted.write_bytes(payload)
            for broken in [{**key,'key':base64.b64encode(os.urandom(32)).decode()},{**key,'release':'b'*64}]:
                with self.subTest(key=broken['release']),self.assertRaises(client.SetupError):client.decrypt_package(metadata,broken,encrypted,root/'clear.zip')
                self.assertFalse((root/'clear.zip').exists())

    def test_archive_traversal_and_symlinks_are_rejected_before_extraction(self):
        for filename,mode in [('Studio/../../escape.py',0),('/Studio/escape.py',0),('Studio/link',0o120777)]:
            with self.subTest(filename=filename),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);path=root/'bad.zip'
                with zipfile.ZipFile(path,'w') as archive:
                    archive.writestr('Studio/desktop_setup.py','valid but must not be extracted')
                    info=zipfile.ZipInfo(filename);info.external_attr=mode<<16;archive.writestr(info,'payload')
                with self.assertRaises(client.SetupError):client.unpack_package(path,root/'out')
                self.assertFalse((root/'out').exists())

    def test_duplicate_normalized_paths_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);path=root/'bad.zip'
            with zipfile.ZipFile(path,'w') as archive:
                archive.writestr('Studio/desktop_setup.py','one');archive.writestr('Studio\\desktop_setup.py','two')
            with self.assertRaises(client.SetupError):client.unpack_package(path,root/'out')
            self.assertFalse((root/'out').exists())

    def test_cloud_refusal_never_installs_or_changes_existing_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);remote={'base_url':'https://cloud.test','uid':'existing','token':'private-existing-token'}
            client.private_json(root/'device.json',remote);before=(root/'device.json').read_bytes()
            cloud=SimpleNamespace(base_url='https://cloud.test',request=Mock(side_effect=urllib.error.HTTPError('https://cloud.test',401,'denied',None,None)))
            ask=Mock()
            with self.assertRaises(client.SetupError):client.enroll(cloud,root,ask=ask)
            ask.assert_not_called();self.assertEqual((root/'device.json').read_bytes(),before)

    def test_pending_pairing_response_loss_reuses_the_same_private_identity(self):
        metadata=package()[2]
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);authorized=[False];received=[]
            def request(path,token=None,data=None):
                if path=='desktop-device/installer':
                    if not authorized[0]:raise urllib.error.HTTPError('https://cloud.test',401,'denied',None,None)
                    return metadata
                received.append(data);authorized[0]=True
                raise client.SetupError('Response lost after enrollment')
            cloud=SimpleNamespace(base_url='https://cloud.test',request=request)
            with self.assertRaises(client.SetupError):client.enroll(cloud,root,ask=lambda _: 'real-looking-test-code-'+'x'*32)
            pending=json.loads((root/'bootstrap-device.json').read_text())
            ask=Mock(side_effect=AssertionError('No new code should be requested'))
            remote,_=client.enroll(cloud,root,ask=ask)
            self.assertEqual(remote['uid'],received[0]['uid']);self.assertEqual(remote['token'],pending['token'])
            self.assertEqual((root/'bootstrap-device.json').stat().st_mode & 0o777,0o600)
            self.assertNotIn('code',(root/'bootstrap-device.json').read_text())

    def test_invalid_code_and_server_error_body_are_not_printed(self):
        code='sensitive-example-code-'+'z'*32;body=io.StringIO()
        def request(path,**kwargs):raise urllib.error.HTTPError('https://cloud.test',403,'do not echo '+code,None,io.BytesIO(code.encode()))
        cloud=SimpleNamespace(base_url='https://cloud.test',request=request)
        with tempfile.TemporaryDirectory() as directory,contextlib.redirect_stdout(body),self.assertRaises(client.SetupError):
            client.enroll(cloud,Path(directory),ask=lambda _:code)
        self.assertNotIn(code,body.getvalue())

    def test_cross_cloud_device_is_not_rebound(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);client.private_json(root/'device.json',{'base_url':'https://other.test','token':'secret'})
            cloud=SimpleNamespace(base_url='https://cloud.test',request=Mock())
            with self.assertRaises(client.SetupError):client.enroll(cloud,root,ask=Mock())
            cloud.request.assert_not_called()

    def test_invalid_metadata_is_rejected(self):
        metadata=package()[2]
        for field,value in [('release','../../master.key'),('nonce','not-base64'),('plain_bytes',-1),('device_id',True),('cipher_bytes',5000000000)]:
            with self.subTest(field=field),self.assertRaises(client.SetupError):client.validate_metadata({**metadata,field:value})

    def test_failed_authorization_cannot_reach_privileged_configuration_or_execute_client(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ,{'XDG_DATA_HOME':str(Path(directory)/'data'),'XDG_CACHE_HOME':str(Path(directory)/'cache')}), \
             patch.object(client,'preflight',return_value=12),patch.object(client,'install_dependencies'), \
             patch.object(client,'Cloud'),patch.object(client,'enroll',side_effect=client.SetupError('Denied')), \
             patch.object(client,'configure_system') as configure,patch.object(client.importlib,'import_module') as execute, \
             contextlib.redirect_stdout(io.StringIO()),self.assertRaises(client.SetupError):
            client.main(['--skip-upgrade'])
        configure.assert_not_called();execute.assert_not_called()


if __name__=='__main__':unittest.main()
