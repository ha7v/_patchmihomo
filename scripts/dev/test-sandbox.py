#!/usr/bin/env python3
"""Live Linux sandbox checks. Run unprivileged, e.g. test-sandbox.py bwrap.

Requires Python 3.9+, procfs, and the selected executables on PATH. Browsers
use new profiles and a loopback page. Missing tools are SKIP (exit 77), missing
runtime evidence is FAIL (exit 1). The last stdout line is JSON.
"""

import argparse
import contextlib
import errno
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time


NAMES = ('user', 'pid', 'ipc', 'mnt', 'net', 'uts')
TOOLS = {'bwrap': 'bwrap', 'chromium': 'chromium', 'firefox': 'firefox-esr'}
SELF = Path('/proc/self')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def namespaces(proc):
    return {name: os.readlink(proc / 'ns' / name) for name in NAMES}


def status(proc):
    fields = ('Name', 'Pid', 'PPid', 'NSpid', 'CapEff', 'NoNewPrivs', 'Seccomp', 'Seccomp_filters')
    values = {}
    for line in (proc / 'status').read_text().splitlines():
        key, _, value = line.partition(':')
        if key in fields:
            values[key] = value.strip()
    return values


def restricted(info):
    return info.get('NoNewPrivs') == '1' and int(info.get('CapEff', '1'), 16) == 0


def bwrap_child():
    maps = {name: (SELF / name).read_text().split() for name in ('uid_map', 'gid_map')}
    mounts = {line.split()[1]: line.split()[2] for line in (SELF / 'mounts').read_text().splitlines()}
    require(mounts.get('/tmp') == 'tmpfs' and mounts.get('/proc') == 'proc', 'tmpfs/proc')
    probe = Path('/tmp/check')
    probe.write_text('ok')
    require(probe.read_text() == 'ok' and stat.S_ISCHR(os.stat('/dev/null').st_mode), 'tmp/dev')
    with open('/dev/null', 'wb') as dev:
        dev.write(b'check')
    # The caller owns this file. EACCES alone would not prove MS_RDONLY.
    marker = Path('/fixture/marker')
    require(marker.read_text() == 'original', 'bind contents')
    try:
        marker.write_text('changed')
    except OSError as exc:
        require(exc.errno == errno.EROFS, str(exc))
    else:
        raise RuntimeError('writable ro-bind')
    info = status(SELF)
    try:
        os.setuid(0)
    except OSError as exc:
        require(exc.errno in (errno.EPERM, errno.EINVAL), str(exc))
        denied = errno.errorcode[exc.errno]
    else:
        raise RuntimeError('setuid(0) succeeded')
    print(json.dumps(dict(pid=os.getpid(), uid=os.getuid(), ns=namespaces(SELF),
                          status=info, setuid=denied, ro_bind='EROFS', **maps)))


def bwrap(binary, work, timeout, evidence):
    before = namespaces(SELF)
    evidence['parent'] = before
    fixture = work / 'fixture'
    fixture.mkdir()
    (fixture / 'marker').write_text('original')
    cmd = [binary, '--unshare-all', '--as-pid-1', '--die-with-parent']
    for d in ('/usr', '/lib', '/lib64'):
        if Path(d).exists():
            cmd += ['--ro-bind', d, d]
    cmd += ['--ro-bind', str(fixture), '/fixture', '--ro-bind', str(Path(__file__).resolve()),
            '/probe.py', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--chdir', '/',
            '--', sys.executable, '-IB', '/probe.py', '--inside-bwrap']
    result = subprocess.run(cmd, timeout=timeout, stdout=subprocess.PIPE, text=True)
    require(namespaces(SELF) == before, 'parent namespaces changed')
    require(result.returncode == 0, f'bwrap exit {result.returncode}')
    child = json.loads(result.stdout)
    evidence['child'] = child
    shared = [name for name in NAMES if child['ns'][name] == before[name]]
    require(not shared, f'shared namespaces: {shared}')
    require(child['pid'] == 1 and child['uid'] == os.getuid(), 'unexpected PID or UID')
    require(restricted(child['status']), 'expected CapEff=0 and NoNewPrivs=1')
    require(child['uid_map'] and child['gid_map'], 'empty ID map')


@contextlib.contextmanager
def page(evidence):
    """A fresh origin and challenge per browser. Only JS sends the DOM value."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Event, Thread

    done = Event()
    n = int.from_bytes(os.urandom(3), 'big')
    result = n * 7 + 3
    html = f'''<!doctype html><output id="answer"></output><script>
        const node = document.getElementById('answer');
        node.textContent = {n} * 7 + 3;
        fetch('/answer/' + node.textContent, {{method: 'POST'}});
    </script>'''.encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path != '/':
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def do_POST(self):
            if self.path != f'/answer/{result}':
                self.send_error(400)
                return
            self.send_response(204)
            self.end_headers()
            evidence['dom'] = f'{n} * 7 + 3 = {result}'
            done.set()

    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}/', done
        finally:
            server.shutdown()
            thread.join()


def content_processes(name, session):
    # Only inspect the new browser session. Zygote/forkserver children may
    # rewrite argv into a single space-separated process title.
    for proc in Path('/proc').glob('[0-9]*'):
        try:
            if os.getsid(int(proc.name)) != session:
                continue
            args = (proc / 'cmdline').read_bytes().replace(bytes(1), b' ').split()
            if b'--no-sandbox' in args:
                raise RuntimeError('sandbox disabled')
            info = status(proc)
            if name == 'chromium':
                if b'--type=renderer' not in args or b'--top-chrome-webui' in args:
                    continue
            elif (b'-contentproc' not in args or
                  info['Name'] not in ('Web Content', 'Isolated Web Co', 'Isolated Web Content')):
                continue
            yield {'status': info, 'ns': namespaces(proc), 'root': os.readlink(proc / 'root')}
        except (FileNotFoundError, ProcessLookupError):
            continue  # process exited during sampling


def isolated(name, parent, child):
    info = child['status']
    if not restricted(info) or info.get('Seccomp') != '2':
        return False
    changed = {k for k in NAMES if child['ns'][k] != parent[k]}
    if name == 'chromium':
        return {'pid', 'net'} <= changed
    # Firefox SandboxChroot uses an empty proc directory, not a PID namespace.
    return {'user', 'ipc', 'net'} <= changed and child['root'] != '/'


def browser(name, binary, work, timeout, evidence):
    profile = work / 'profile'
    profile.mkdir()
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(work), 'LANG': 'C.UTF-8',
           'XDG_RUNTIME_DIR': str(work)}
    if name == 'chromium':
        flags = ['--headless', '--no-first-run', '--disable-background-networking',
                 f'--user-data-dir={profile}']
    else:
        flags = ['-headless', '-no-remote', '-profile', str(profile)]
    parent = evidence['parent'] = namespaces(SELF)
    with page(evidence) as (url, done):
        proc = subprocess.Popen([binary, *flags, url], env=env, start_new_session=True,
                                stdout=sys.stderr, stdin=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f'browser exited {proc.returncode}')
                if not done.wait(0.25):
                    continue
                samples = list(content_processes(name, proc.pid))
                if samples:
                    evidence['samples'] = samples
                    if all(isolated(name, parent, child) for child in samples):
                        return
                time.sleep(0.25)
            raise RuntimeError('missing live sandbox evidence' if done.is_set() else 'no JS response')
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tests', nargs='*', metavar='TEST', help=', '.join(TOOLS))
    parser.add_argument('--timeout', type=int, default=90, help='seconds per test')
    args = parser.parse_args()
    if set(args.tests) - TOOLS.keys() or args.timeout <= 0:
        parser.error('unknown test or invalid timeout')
    results = {}
    for name in dict.fromkeys(args.tests or TOOLS):
        binary = shutil.which(TOOLS[name])
        row = results[name] = {}
        if not binary:
            row.update(result='SKIP', reason=f'{TOOLS[name]} not found')
        else:
            try:
                with tempfile.TemporaryDirectory(prefix='sandbox-') as work:
                    if name == 'bwrap':
                        bwrap(binary, Path(work), args.timeout, row)
                    else:
                        browser(name, binary, Path(work), args.timeout, row)
                row['result'] = 'PASS'
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
                row.update(result='FAIL', reason=str(exc))
        print(row['result'], name, *([row['reason']] if 'reason' in row else []), flush=True)
    counts = {k: sum(row['result'] == k for row in results.values())
              for k in ('PASS', 'FAIL', 'SKIP')}
    print(json.dumps(dict(uid=os.getuid(), tests=results, counts=counts)))
    return 1 if counts['FAIL'] else 77 if counts['SKIP'] else 0


if __name__ == '__main__':
    if 0 in os.getresuid() or int(status(SELF)['CapEff'], 16):
        sys.exit('run as an ordinary non-root user without effective capabilities')
    if sys.argv[1:] == ['--inside-bwrap']:
        bwrap_child()
    else:
        sys.exit(main())
