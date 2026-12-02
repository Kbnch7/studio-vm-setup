#!/usr/bin/env bash
# Public launcher. Cloud credentials and installer decryption keys are never embedded here.
set -Eeuo pipefail
if ! command -v python3 >/dev/null 2>&1; then
  if (( EUID == 0 )); then
    apt-get update
    apt-get install -y python3 ca-certificates
  else
    sudo apt-get update
    sudo apt-get install -y python3 ca-certificates
  fi
fi
exec /usr/bin/python3 - "$@" <<'STUDIO_BOOTSTRAP_PYTHON'
import argparse
import base64
import fcntl
import getpass
import hashlib
import importlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import pwd
import re
import secrets
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from uuid import uuid4
import zipfile

DEFAULT_SERVER = 'https://82.25.58.165'
MAX_PACKAGE_BYTES = 160 * 1024 * 1024
TAILSCALE_URL = 'https://tailscale.com/install.sh'
TAILSCALE_SHA256 = '4207f322e10ad26b3054abe7c99dfb54da09843c8d0a50d0a82f8eff4972a0d1'
HEX64 = re.compile(r'^[0-9a-f]{64}$')


class SetupError(RuntimeError):
    pass


class NoCloudRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        # urllib otherwise forwards Authorization to a redirected destination.
        raise SetupError('Облако перенаправило защищённый запрос. Проверь адрес сервера.')


def transport_message(error):
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, ssl.SSLCertVerificationError):
        return 'Не удалось проверить сертификат облака. Проверь дату и время в VM и обновление ca-certificates.'
    if isinstance(reason, socket.gaierror):
        return 'Не удалось определить адрес облака. Проверь DNS в виртуалке.'
    if isinstance(reason, ConnectionRefusedError):
        return 'Сервер облака отклонил соединение. Сайт может быть временно недоступен.'
    if isinstance(reason, TimeoutError):
        if 'handshake' in str(reason).lower():
            return 'Истекло время установки защищённого соединения с облаком.'
        return 'Сервер облака не ответил вовремя. Интернет может работать, даже если этот сервер недоступен из VM.'
    if isinstance(reason, ssl.SSLError):
        return 'Не удалось установить защищённое соединение с облаком.'
    return 'Соединение с облаком прервалось до завершения запроса.'


def progress(message):
    print(message, flush=True)


def run(command, **kwargs):
    try:
        return subprocess.run(command, check=True, **kwargs)
    except subprocess.CalledProcessError as error:
        raise SetupError(f'Команда {command[0]} завершилась с ошибкой {error.returncode}.') from None


def admin_command(command):
    return list(command) if os.geteuid() == 0 else ['sudo', *command]


def admin_run(command, **kwargs):
    return run(admin_command(command), **kwargs)


def display_identity(display):
    # X11's default screen can be written as :0 or :0.0. Keep server/transport and
    # non-default screen names distinct so another session is never selected.
    return re.sub(r'(:[0-9]+)\.0$', r'\1', display or '')


def root_desktop_environment(proc=Path('/proc'), uid=0):
    """Accept root's own desktop; sudo inside another user's Xfce is a different session."""
    sessions = []
    wanted = {'DISPLAY', 'XAUTHORITY', 'DBUS_SESSION_BUS_ADDRESS', 'XDG_RUNTIME_DIR',
              'XDG_SESSION_TYPE', 'XDG_CURRENT_DESKTOP', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME'}
    for process in proc.glob('[0-9]*'):
        try:
            if process.stat().st_uid != uid or (process / 'comm').read_text().strip() != 'xfce4-session':
                continue
            environment = {}
            for entry in (process / 'environ').read_bytes().split(b'\0'):
                key, separator, value = entry.partition(b'=')
                name = key.decode(errors='replace')
                if separator and name in wanted:
                    environment[name] = value.decode()
            if environment.get('DISPLAY'):
                sessions.append(environment)
        except (OSError, ValueError):
            continue
    if not sessions or len({display_identity(e['DISPLAY']) for e in sessions}) != 1:
        raise SetupError('Для запуска от root нужен открытый рабочий стол Xfce самого root. В обычном сеансе запускай команду без sudo перед bash.')
    environment = sessions[0]
    if os.getenv('DISPLAY') and display_identity(os.getenv('DISPLAY')) != display_identity(environment['DISPLAY']):
        raise SetupError('Экран терминала отличается от экрана рабочего стола root. Запусти команду в терминале этого рабочего стола.')
    # su/sudo can retain another HOME. After verifying the desktop's real UID,
    # use that account's directories instead of creating credentials in that HOME.
    home = Path(pwd.getpwuid(uid).pw_dir)
    environment['HOME'] = str(home)
    for key, suffix in [('XDG_CONFIG_HOME', '.config'), ('XDG_DATA_HOME', '.local/share'), ('XDG_CACHE_HOME', '.cache')]:
        environment.setdefault(key, str(home / suffix))
    return environment


def private_directory(path):
    path = Path(path)
    if path.is_symlink():
        raise SetupError('Папка настройки не должна быть символической ссылкой.')
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.stat().st_uid != os.getuid():
        raise SetupError('Папка Studio принадлежит другому пользователю. Запусти настройку её владельцем.')
    path.chmod(0o700)
    return path


def private_json(path, value):
    if path.is_symlink():
        raise SetupError('Файл подключения не должен быть символической ссылкой.')
    temporary = path.with_name(path.name + '.' + secrets.token_hex(8) + '.partial')
    try:
        with os.fdopen(os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def read_private(path):
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise SetupError('Небезопасный файл подключения Studio.')
    path.chmod(0o600)
    return json.loads(path.read_text())


def preflight(args):
    if platform.system() != 'Linux' or platform.machine() not in {'x86_64', 'amd64'}:
        raise SetupError('Нужен Linux x86_64 внутри графического сеанса Xfce.')
    if sys.version_info < (3, 11):
        raise SetupError('Нужен Python 3.11 или новее.')
    release = {}
    for line in Path('/etc/os-release').read_text().splitlines():
        key, separator, value = line.partition('=')
        if separator:
            release[key] = ' '.join(shlex.split(value))
    if release.get('ID') != 'debian' or release.get('VERSION_ID') not in {'12', '13'}:
        raise SetupError('Этот скрипт рассчитан на Debian 12/13 с Xfce.')
    if os.geteuid() == 0:
        os.environ.update(root_desktop_environment())
    desktop = (os.getenv('XDG_CURRENT_DESKTOP', '') + ':' + os.getenv('DESKTOP_SESSION', '')).lower()
    if os.getenv('XDG_SESSION_TYPE') != 'x11' or 'xfce' not in desktop or not os.getenv('DISPLAY'):
        raise SetupError('Открой терминал внутри рабочего стола Xfce/X11.')
    if not shutil.which('systemctl'):
        raise SetupError('Для настройки нужен Linux с systemd.')
    if os.geteuid() != 0 and not shutil.which('sudo'):
        raise SetupError('Для настройки обычному пользователю нужен sudo.')
    result = subprocess.run(['systemctl', '--user', 'show-environment'], capture_output=True)
    if result.returncode:
        raise SetupError('Не найден пользовательский сеанс systemd. Войди в Xfce обычным способом.')
    if not args.skip_autologin:
        manager = Path('/etc/X11/default-display-manager')
        if not manager.is_file() or Path(manager.read_text().strip()).name != 'lightdm':
            raise SetupError('Автовход рассчитан на LightDM. Для другого менеджера используй --skip-autologin.')
    return int(release['VERSION_ID'])


def install_dependencies(version, skip_upgrade):
    packages = ['curl', 'unzip', 'ca-certificates', 'python3', 'python3-cryptography', 'python3-gi',
                'python3-pyatspi', 'python3-dbus', 'gir1.2-gtk-3.0', 'at-spi2-core', 'dbus-x11',
                'wmctrl', 'x11-utils', 'x11-xserver-utils', 'xfconf', 'libglib2.0-bin', 'tesseract-ocr', 'tesseract-ocr-eng',
                'gcc', 'make', 'libc6-dev', 'libgl1', 'libegl1', 'libopengl0', 'libxkbcommon-x11-0',
                'libxcb-cursor0', 'libpulse0', 'libasound2t64' if version >= 13 else 'libasound2']
    if os.geteuid() == 0:
        packages.append('pamtester')
    if os.geteuid() != 0:
        run(['sudo', '-v'])
    admin_run(['apt-get', 'update'])
    if not skip_upgrade:
        admin_run(['env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', 'upgrade', '-y'])
    admin_run(['env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', 'install', '-y', *packages])


class Cloud:
    def __init__(self, base_url, opener=None):
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment or parts.path not in {'', '/'}:
            raise SetupError('Для облака нужен корневой адрес HTTPS без пароля и параметров.')
        self.base_url = base_url.rstrip('/')
        self.custom_opener = opener is not None
        self.opener = opener or self.new_opener()

    @staticmethod
    def new_opener():
        context = ssl.create_default_context()
        context.set_alpn_protocols(['http/1.1'])
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoCloudRedirect())

    def request(self, path, token=None, data=None):
        headers = {'Content-Type': 'application/json', 'Cache-Control': 'no-store'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        request = urllib.request.Request(self.base_url + '/api/' + path,
            data=json.dumps(data).encode() if data is not None else None, headers=headers)
        # Pairing retries reuse one persisted UID/token. Key retrieval is read-only despite using POST.
        for attempt in range(2):
            try:
                with self.opener.open(request, timeout=20) as response:
                    raw = response.read(64 * 1024 + 1)
                    if len(raw) > 64 * 1024:
                        raise SetupError('Облако вернуло слишком большой ответ.')
                    return json.loads(raw)
            except urllib.error.HTTPError:
                raise
            except (urllib.error.URLError, TimeoutError, OSError) as error:
                reason = error.reason if isinstance(error, urllib.error.URLError) else error
                if attempt or isinstance(reason, ssl.SSLCertVerificationError):
                    raise SetupError(transport_message(error) + ' Повтори ту же команду установки; сохранённое подключение продолжится.') from None
                progress('Облако пока не ответило. Повторяем запрос с тем же подключением…')
                if not self.custom_opener:
                    self.opener = self.new_opener()
                time.sleep(1)
        raise SetupError('Облако не ответило.')

    def download(self, metadata, token, target, cache=None):
        release = metadata['release']
        if target.is_symlink():
            raise SetupError('Небезопасный путь скачивания пакета.')
        saved = private_directory(cache) / (release + '.enc') if cache is not None else target
        partial = saved.with_suffix('.partial')
        expected = metadata['cipher_bytes']

        def digest(path):
            with path.open('rb') as stream:
                return hashlib.file_digest(stream, 'sha256').hexdigest()

        def check_path(path):
            if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_uid != os.getuid())):
                raise SetupError('Небезопасный файл кэша установки.')
            if path.exists():
                path.chmod(0o600)

        def finish():
            if saved != target:
                with saved.open('rb') as incoming, target.open('xb') as output:
                    target.chmod(0o600)
                    shutil.copyfileobj(incoming, output)

        check_path(saved); check_path(partial)
        if saved.exists():
            if saved.stat().st_size == expected and digest(saved) == metadata['cipher_sha256']:
                progress('Защищённый пакет уже скачан. Проверка кэша пройдена.')
                finish(); return
            saved.unlink()
        if partial.exists() and (partial.stat().st_size > expected or
                (partial.stat().st_size == expected and digest(partial) != metadata['cipher_sha256'])):
            partial.unlink()
        if partial.exists() and partial.stat().st_size == expected:
            partial.replace(saved); finish(); return
        started = last_report = time.monotonic()
        for attempt in range(4):
            offset = partial.stat().st_size if partial.exists() else 0
            headers = {'Authorization': 'Bearer ' + token, 'Cache-Control': 'no-store'}
            if offset:
                headers['Range'] = f'bytes={offset}-'
                progress(f'Продолжаем скачивание с {offset // (1024 * 1024)} МБ из {expected // (1024 * 1024)} МБ…')
            request = urllib.request.Request(self.base_url + '/api/desktop-device/installer/' + release + '/archive', headers=headers)
            try:
                with self.opener.open(request, timeout=30) as response:
                    if response.status == 206:
                        match = re.fullmatch(r'bytes ([0-9]+)-([0-9]+)/([0-9]+)', response.headers.get('Content-Range', ''))
                        if not match or int(match[1]) != offset or int(match[3]) != expected or not offset <= int(match[2]) < expected:
                            raise SetupError('Облако вернуло неверный диапазон пакета. Установка остановлена.')
                    elif response.status == 200:
                        offset = 0  # A server without Range support sends a complete new copy.
                    else:
                        raise SetupError('Облако вернуло неподдерживаемый ответ при скачивании.')
                    received = offset
                    with partial.open('ab' if offset else 'wb') as output:
                        partial.chmod(0o600)
                        while chunk := response.read(64 * 1024):
                            received += len(chunk)
                            if received > expected or received > MAX_PACKAGE_BYTES + 16:
                                raise SetupError('Размер пакета не соответствует данным облака.')
                            output.write(chunk)
                            now = time.monotonic()
                            if now - started > 1800:
                                raise SetupError('Скачивание заняло больше 30 минут. Скачанная часть сохранена: повтори ту же команду установки.')
                            if now - last_report >= 3:
                                progress(f'Скачиваем защищённый пакет: {received // (1024 * 1024)} из {expected // (1024 * 1024)} МБ…')
                                last_report = now
                if received == expected:
                    if digest(partial) != metadata['cipher_sha256']:
                        partial.unlink()
                        raise SetupError('Контрольная сумма защищённого пакета не совпала. Установка остановлена.')
                    partial.replace(saved); finish(); return
                error = OSError('Incomplete archive transfer')
            except urllib.error.HTTPError:
                raise
            except (urllib.error.URLError, TimeoutError, OSError) as caught:
                error = caught
                reason = caught.reason if isinstance(caught, urllib.error.URLError) else caught
                if isinstance(reason, ssl.SSLCertVerificationError):
                    raise SetupError(transport_message(caught)) from None
            if attempt == 3:
                raise SetupError(transport_message(error) + ' Скачанная часть сохранена. Повтори ту же команду установки.') from None
            progress('Передача пакета прервалась. Скачанная часть сохранена, дозагружаем…')
            if not self.custom_opener:
                self.opener = self.new_opener()
            time.sleep(1)


def validate_metadata(metadata):
    try:
        if (metadata['format'] != 1 or not HEX64.fullmatch(metadata['release'])
                or not HEX64.fullmatch(metadata['cipher_sha256'])
                or type(metadata['plain_bytes']) is not int or not 0 < metadata['plain_bytes'] <= MAX_PACKAGE_BYTES
                or metadata['cipher_bytes'] != metadata['plain_bytes'] + 16
                or len(base64.b64decode(metadata['nonce'], validate=True)) != 12
                or type(metadata['device_id']) is not int or metadata['device_id'] <= 0):
            raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise SetupError('Облако вернуло неподдерживаемые параметры пакета.') from None
    return metadata


def enroll(cloud, home, ask=getpass.getpass):
    device_file, pending_file = home / 'device.json', home / 'bootstrap-device.json'
    for path in (device_file, pending_file):
        if not path.exists():
            continue
        remote = read_private(path)
        if remote.get('base_url', '').rstrip('/') != cloud.base_url:
            raise SetupError('Сохранённое устройство относится к другому облаку. Его подключение не изменено.')
        try:
            metadata = validate_metadata(cloud.request('desktop-device/installer', token=remote['token']))
            remote['device_id'] = metadata['device_id']
            return remote, metadata
        except urllib.error.HTTPError as error:
            if path == device_file or error.code != 401:
                raise SetupError('Облако не разрешило установку. Проверь, что кабинет и устройство активны.') from None
    if pending_file.exists():
        pending = read_private(pending_file)
    else:
        pending = {'base_url': cloud.base_url, 'uid': str(uuid4()), 'token': secrets.token_urlsafe(48)}
        private_json(pending_file, pending)
    for _ in range(3):
        try:
            code = ask('Создай свежий код в облаке: «Аккаунты → Устройства отправки». Вставь код (ввод скрыт): ').strip()
        except (EOFError, OSError):
            raise SetupError('Код нужно ввести в терминале внутри VM.') from None
        if not 20 <= len(code) <= 100:
            progress('Код подключения имеет неверный формат.')
            continue
        payload = {'uid': pending['uid'], 'token': pending['token'], 'code': code, 'platform': 'linux-x11'}
        try:
            result = cloud.request('desktop-device/pair', data=payload)
        except urllib.error.HTTPError as error:
            if error.code == 403:
                progress('Код недействителен, использован или истёк. Создай новый код в облаке.')
                continue
            raise SetupError('Облако отказало в подключении устройства.') from None
        if result.get('device', {}).get('revoked') or type(result.get('device', {}).get('id')) is not int:
            raise SetupError('Не удалось подтвердить регистрацию устройства.')
        pending['device_id'] = result['device']['id']
        private_json(pending_file, pending)
        metadata = validate_metadata(cloud.request('desktop-device/installer', token=pending['token']))
        if metadata['device_id'] != pending['device_id']:
            raise SetupError('Идентификатор подключённого устройства изменился.')
        return pending, metadata
    raise SetupError('Подключение не подтверждено. Повтори команду со свежим кодом из облака.')


def decrypt_package(metadata, key_response, encrypted, target):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    try:
        key = base64.b64decode(key_response['key'], validate=True)
        if key_response['release'] != metadata['release'] or len(key) != 32:
            raise ValueError()
        if encrypted.stat().st_size != metadata['cipher_bytes']:
            raise ValueError()
        payload = encrypted.read_bytes()
        if len(payload) != metadata['cipher_bytes'] or hashlib.sha256(payload).hexdigest() != metadata['cipher_sha256']:
            raise ValueError()
        plain = AESGCM(key).decrypt(base64.b64decode(metadata['nonce'], validate=True), payload,
                                   b'StudioDesktopInstaller-v1\0' + metadata['release'].encode('ascii'))
        if len(plain) != metadata['plain_bytes'] or hashlib.sha256(plain).hexdigest() != metadata['release']:
            raise ValueError()
    except (KeyError, TypeError, ValueError, InvalidTag):
        raise SetupError('Не удалось подтвердить подлинность пакета и ключа. Установка остановлена.') from None
    with target.open('xb') as output:
        target.chmod(0o600)
        output.write(plain)


def unpack_package(archive, destination):
    with zipfile.ZipFile(archive) as source:
        items, seen = source.infolist(), set()
        if len(items) > 200 or sum(i.file_size for i in items) > 200 * 1024 * 1024:
            raise SetupError('Неожиданный размер содержимого установщика.')
        for item in items:
            path = PurePosixPath(item.filename.replace('\\', '/'))
            mode = stat.S_IFMT(item.external_attr >> 16)
            if (path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] != 'Studio'
                    or mode not in {0, stat.S_IFREG, stat.S_IFDIR} or item.flag_bits & 1
                    or path.parts in seen or any('\x00' in part or ':' in part for part in path.parts)):
                raise SetupError('Пакет содержит неподдерживаемый путь или ссылку.')
            seen.add(path.parts)
        for item in items:
            path = destination.joinpath(*PurePosixPath(item.filename.replace('\\', '/')).parts)
            if item.is_dir():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
            else:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with source.open(item) as incoming, path.open('xb') as output:
                    shutil.copyfileobj(incoming, output)
                path.chmod(0o700)
    if not (destination / 'Studio/desktop_setup.py').is_file():
        raise SetupError('В пакете не найден установщик Studio.')
    return destination / 'Studio'


def root_autologin_profile(original):
    """Keep the distro's account/session rules in a separate, root-only PAM service."""
    pattern = r'(?m)^([ \t]*auth[ \t]+(?:required|requisite)[ \t]+pam_succeed_if\.so[ \t]+)user[ \t]+!=[ \t]+root(\b[^\n]*)$'
    profile = re.sub(pattern, r'\1user = root\2', original)
    active = '\n'.join(line for line in profile.splitlines() if not line.lstrip().startswith('#'))
    if re.search(r'\buser\s+!=\s+root\b', active):
        raise SetupError('В LightDM нестандартный запрет root. Автовход не изменён; для установки используй --skip-autologin.')
    return '# Studio root desktop autologin\nauth requisite pam_succeed_if.so user = root quiet_success\n' + profile


def install_system_file(source, destination, backup_name):
    target = Path(destination)
    if target.exists() and target.read_bytes() != source.read_bytes():
        admin_run(['install', '-d', '-m', '700', '/var/backups/studio-vm-setup'])
        admin_run(['cp', '--no-clobber', destination, '/var/backups/studio-vm-setup/' + backup_name])
    admin_run(['install', '-d', str(target.parent)])
    admin_run(['install', '-m', '644', str(source), destination])


def configure_system(args, username, work):
    if not args.skip_autologin:
        target = '/etc/lightdm/lightdm.conf.d/60-studio-autologin.conf'
        source = work / 'autologin.conf'
        service = ''
        if username == 'root':
            if os.geteuid() != 0:
                raise SetupError('Настройка сеанса root доступна только из самого root-сеанса.')
            name = 'studio-lightdm-root-autologin'
            pam = work / 'root-autologin.pam'
            pam.write_text(root_autologin_profile(Path('/etc/pam.d/lightdm-autologin').read_text()))
            install_system_file(pam, '/etc/pam.d/' + name, 'root-autologin.pam.before')
            # Validate the actual local PAM stack before selecting it for the next boot.
            run(['pamtester', name, 'root', 'authenticate', 'acct_mgmt'], stdout=subprocess.DEVNULL)
            service = 'pam-autologin-service=' + name + '\n'
        source.write_text(f'[Seat:*]\nautologin-user={username}\nautologin-user-timeout=0\nautologin-session=xfce\n' + service)
        install_system_file(source, target, 'autologin.conf.before')
    if not args.skip_idle:
        admin_run(['systemctl', 'mask', 'sleep.target', 'suspend.target', 'hibernate.target', 'hybrid-sleep.target'])
    if not args.skip_ssh:
        admin_run(['env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', 'install', '-y', 'openssh-server'])
        admin_run(['systemctl', 'enable', '--now', 'ssh.service'])


def setup_tailscale(work):
    if not shutil.which('tailscale'):
        context = ssl.create_default_context()
        request = urllib.request.Request(TAILSCALE_URL)
        with urllib.request.urlopen(request, timeout=30, context=context) as response:
            script = response.read(256 * 1024 + 1)
        if hashlib.sha256(script).hexdigest() != TAILSCALE_SHA256:
            raise SetupError('Официальный установщик Tailscale изменился. Обнови скрипт настройки Studio.')
        path = work / 'tailscale-install.sh'
        path.write_bytes(script)
        path.chmod(0o600)
        admin_run(['/bin/sh', str(path)])
    admin_run(['systemctl', 'enable', '--now', 'tailscaled.service'])
    result = subprocess.run(['tailscale', 'status', '--json'], text=True, capture_output=True, timeout=15)
    state = json.loads(result.stdout)
    if state.get('BackendState') == 'Running':
        progress('Tailscale запущен: ' + ', '.join(state.get('TailscaleIPs', [])))
        return
    if state.get('BackendState') == 'NeedsMachineAuth':
        progress('Tailscale ожидает подтверждения устройства в панели администратора Tailscale.')
        return
    command = admin_command(['tailscale', 'up', '--json', '--timeout=5s'])
    if state.get('BackendState') == 'NeedsLogin':
        command.append('--accept-dns=false')
    result = subprocess.run(command, text=True, capture_output=True, timeout=30)
    decoder, rest, url = json.JSONDecoder(), result.stdout.strip(), None
    while rest:
        try:
            event, end = decoder.raw_decode(rest)
        except ValueError:
            break
        rest = rest[end:].strip()
        if isinstance(event, dict) and event.get('AuthURL'):
            url = event['AuthURL']
    if url:
        if not re.fullmatch(r'https://login\.tailscale\.com/a/[A-Za-z0-9_-]+', url):
            raise SetupError('Tailscale вернул неизвестный адрес входа.')
        progress('Для удалённого доступа войди в свой Tailscale по ссылке: ' + url)
        if shutil.which('xdg-open'):
            subprocess.Popen(['xdg-open', url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elif result.returncode:
        raise SetupError('Tailscale установлен, но вход не начат. Выполни ' + shlex.join(admin_command(['tailscale', 'up'])) + '.')


def main(argv=None):
    parser = argparse.ArgumentParser(description='Настройка выделенной Debian VM и защищённая установка Studio')
    parser.add_argument('--server')
    parser.add_argument('--check', action='store_true', help='Только проверка системы, без изменений')
    for feature in ('autologin', 'idle', 'ssh', 'tailscale', 'upgrade'):
        parser.add_argument('--skip-' + feature, action='store_true')
    args = parser.parse_args(argv)
    version = preflight(args)
    if args.check:
        progress('Поддерживаемая система: Debian x86_64, Xfce/X11, пользовательский systemd.')
        return 0
    os.umask(0o077)
    home = private_directory(Path(os.getenv('XDG_DATA_HOME', str(Path.home() / '.local/share'))) / 'StudioDesktopPilot')
    cache = private_directory(Path(os.getenv('XDG_CACHE_HOME', str(Path.home() / '.cache'))) / 'studio-vm-setup')
    with (cache / 'setup.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SetupError('Другая настройка Studio уже выполняется.') from None
        progress('1/5. Обновляем систему и устанавливаем компоненты…')
        install_dependencies(version, args.skip_upgrade)
        saved = home / 'device.json'
        default_server = read_private(saved).get('base_url', DEFAULT_SERVER) if saved.exists() else DEFAULT_SERVER
        cloud = Cloud(args.server or default_server)
        progress('2/5. Подтверждаем доступ к облаку…')
        remote, metadata = enroll(cloud, home)
        with tempfile.TemporaryDirectory(prefix='private-', dir=cache) as directory:
            work = Path(directory)
            progress('3/5. Скачиваем и проверяем зашифрованное приложение…')
            cloud.download(metadata, remote['token'], work / 'package.enc', cache=cache / 'artifacts')
            key = cloud.request('desktop-device/installer/' + metadata['release'] + '/key', token=remote['token'], data={})
            decrypt_package(metadata, key, work / 'package.enc', work / 'package.zip')
            key.clear()
            package = unpack_package(work / 'package.zip', work / 'unpacked')
            sys.path.insert(0, str(package))
            setup = importlib.import_module('desktop_setup')
            setup.prepare_application(progress)
            progress('4/5. Настраиваем сеанс и запускаем Studio…')
            current = cloud.request('desktop-device/config', token=remote['token'])['device']
            if current.get('maintenance'):
                raise SetupError('Устройство уже обновляется. Повтори настройку после завершения обновления.')
            private_json(home / 'device.json', remote)
            configure_system(args, pwd.getpwuid(os.getuid()).pw_name, work)
            if not args.skip_idle:
                importlib.import_module('desktop_session').configure_session()
            setup.install(cloud.base_url, '', progress)
            (home / 'bootstrap-device.json').unlink(missing_ok=True)
            progress('5/5. Проверяем удалённый доступ…')
            if not args.skip_tailscale:
                try:
                    setup_tailscale(work)
                except (SetupError, OSError, ValueError, subprocess.TimeoutExpired):
                    progress('Studio подключена. Настройка Tailscale не завершена: открой приложение Studio → «Настроить Tailscale».')
        progress('Studio подключена к облаку. Добавляй аккаунты на сайте. Автозапуск агента включён.')
        progress('Проверка службы: systemctl --user is-active studio-desktop-agent.service')
        progress('Диагностика: journalctl --user -u studio-desktop-agent.service -n 50 --no-pager')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print('\nНастройка прервана. Сохранённое подключение можно продолжить той же командой.', file=sys.stderr)
        raise SystemExit(130)
    except (RuntimeError, urllib.error.HTTPError, zipfile.BadZipFile, json.JSONDecodeError, OSError) as error:
        if isinstance(error, RuntimeError):
            message = str(error)
        elif isinstance(error, urllib.error.HTTPError):
            message = f'Облако вернуло HTTP {error.code}. Повтори ту же команду; сохранённое подключение продолжится.'
        else:
            message = 'Настройка не завершена. Скачанная часть и подключение сохранены: повтори ту же команду.'
        print('Ошибка: ' + message, file=sys.stderr)
        raise SystemExit(1)
STUDIO_BOOTSTRAP_PYTHON
