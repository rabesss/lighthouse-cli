import { execFile, execFileSync, spawn } from 'node:child_process';
import { createCipheriv, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';

const { WebSocketServer } = createRequire(import.meta.url)('ws');
const root = resolve(process.argv[2]);
const proof = `${root}/proof`;
process.umask(0o077);
const cwd = mkdtempSync('/tmp/lh-native-');
const address = `unix:path=${cwd}/bus`;
const env = {
    HOME: cwd, XDG_RUNTIME_DIR: cwd, XDG_DATA_HOME: `${cwd}/data`,
    XDG_CONFIG_HOME: `${cwd}/config`, XDG_CACHE_HOME: `${cwd}/cache`,
    DBUS_SESSION_BUS_ADDRESS: address, GIO_EXTRA_MODULES: `${root}/gio`,
    GIO_USE_TLS: 'gnutls', LD_LIBRARY_PATH: `${root}/deps/usr/lib/x86_64-linux-gnu`,
    PATH: '/nonexistent',
};
const options = { cwd, env, timeout: 10000 };
const daemons = [], servers = [];
const key = randomBytes(32), cookie = randomBytes(32).toString('hex');
const save = (name, value) => writeFileSync(`${cwd}/${name}`, value);
const read = name => readFileSync(`${cwd}/${name}`);

function check(ok, why) {
    if (!ok) throw Error(why);
}

async function daemon(file, args, ready) {
    const child = spawn(file, args, { cwd, env, stdio: 'ignore' });
    daemons.push(child);
    await once(child, 'spawn');
    for (let i = 0; i < 100; i++) {
        if (ready()) return;
        check(child.exitCode === null, `Daemon stopped: ${file}`);
        await delay(30);
    }
    throw Error(`Daemon not ready: ${file}`);
}

async function call(args, expected, input) {
    const { code, out, err } = await new Promise(resolve => {
        const p = execFile(proof, args, options, (error, out, err) =>
            resolve({ code: error ? error.code : 0, out, err }));
        p.stdin.end(input);
    });
    for (const secret of [cookie, key.toString('hex')]) {
        check(!out.includes(secret) && !err.includes(secret), 'Secret in output');
    }
    console.log(`$ ./proof ${args.map(s => JSON.stringify(s)).join(' ')}${input ? ' < private-pipe' : ''}`);
    console.log(`stdout: ${JSON.stringify(out)}\nstderr: ${JSON.stringify(err)}\nexit: ${code}`);
    check(code === (expected.ok ? 0 : 1), 'Wrong exit');
    check(isDeepStrictEqual(JSON.parse(out), expected), 'Wrong JSON');
    check(err === (expected.ok ? '' : expected.error.message + '\n'), 'Wrong diagnostic');
}

function credentials(name) {
    execFileSync('/usr/bin/openssl', ['req', '-x509', '-newkey', 'ec',
        '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1',
        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
        '-keyout', `${name}.key`, '-out', `${name}.pem`], { ...options, stdio: 'ignore' });
    return { key: read(`${name}.key`), cert: read(`${name}.pem`) };
}

async function listen(server) {
    servers.push(server);
    await once(server, 'listening');
    return String(server.address().port);
}

const ok = data => ({ ok: true, data });
const fail = (code, message) => ({ ok: false, error: { code, message } });
const courses = [{ id: 42, name: 'Signals & "Systems"' }, { id: 15, name: 'History' },
    { id: 99, name: 'Signals β' }];

try {
    await daemon('/usr/bin/dbus-daemon', ['--session', '--nofork', '--nopidfile',
        `--address=${address}`], () => existsSync(`${cwd}/bus`));
    await daemon(`${root}/deps/usr/bin/gnome-keyring-daemon`, ['--foreground',
        '--components=secrets', `--control-directory=${cwd}/control`], () =>
        execFileSync('/usr/bin/dbus-send', ['--session', '--print-reply',
            '--dest=org.freedesktop.DBus', '/org/freedesktop/DBus',
            'org.freedesktop.DBus.NameHasOwner', 'string:org.freedesktop.secrets'],
            options).includes('boolean true'));
    console.log('Private D-Bus: org.freedesktop.secrets has owner');
    await call(['keyring', 'absent'], ok('absent'));
    await call(['keyring', 'store'], ok('stored'), key.toString('hex'));
    await call(['keyring', 'read'], ok('matched'), key.toString('hex'));

    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    const sealed = Buffer.concat([nonce, cipher.update(cookie), cipher.final(), cipher.getAuthTag()]);
    save('session.bin', sealed);
    check(!read('session.bin').includes(cookie), 'Plaintext in session file');
    let accepted = 0, expired = false, badRequests = 0, rejected = 0;
    const good = await listen(createServer(credentials('ca'), (req, res) => {
        if (req.url !== '/courses' || req.method !== 'GET' ||
            req.headers.cookie !== `session=${cookie}`) {
            rejected++;
            res.writeHead(403).end();
            return;
        }
        accepted++;
        res.writeHead(expired ? 401 : 200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(expired ? {} : courses));
    }).listen(0, '127.0.0.1'));
    const bad = await listen(createServer(credentials('other'), (_, res) => {
        badRequests++;
        res.end('[]');
    }).listen(0, '127.0.0.1'));
    const list = ['list', good, 'Signals'];
    await call(list, ok([courses[0], courses[2]]));
    await call(['list', good, 'History'], ok([courses[1]]));
    await call(['list', good, 'missing'], ok([]));
    await call(['list', bad, 'Signals'], fail('certificate', 'HTTPS certificate verification failed.'));
    sealed[91] ^= 1;
    save('session.bin', sealed);
    await call(list, fail('decrypt', 'Session authentication failed.'));
    check(accepted === 3 && rejected === 0 && badRequests === 0, 'Unexpected HTTPS request');
    sealed[91] ^= 1;
    save('session.bin', sealed);
    expired = true;
    await call(list, fail('session_expired', 'Session expired. Sign in again.'));
    check(accepted === 4 && rejected === 0 && badRequests === 0, 'Expected one authenticated expiry');
    console.log('HTTPS: 3 x 200 + 1 x 401 with exact cookie; 0 wrong, 0 untrusted, 0 after tag change');
    await call(['keyring', 'delete'], ok('deleted'));
    await call(['keyring', 'absent'], ok('absent'));
    await call(list, fail('key', 'Session key unavailable.'));
    check(accepted === 4 && rejected === 0, 'Request without key');

    save('signin.html', '<form action="/decoy"></form><FORM id=signin ACTION="/enter?x=1&amp;y=2"></FORM>');
    await call(['html'], ok('/enter?x=1&y=2'));
    save('signin.html', '<form action="/decoy"></form>');
    await call(['html'], fail('form', 'Missing sign-in action.'));

    const ws = new WebSocketServer({ host: '127.0.0.1', port: 0, path: '/devtools/browser/proof' });
    const port = await listen(ws);
    let messages = 0;
    ws.on('connection', socket => socket.on('message', raw => {
        if (!isDeepStrictEqual(JSON.parse(raw), { id: 7, method: 'Browser.getVersion' })) return;
        messages++;
        socket.send(JSON.stringify({ id: messages === 1 ? 7 : 8, result: { product: 'Fake/1' } }));
    }));
    await call(['cdp', port], ok({ product: 'Fake/1' }));
    await call(['cdp', port], fail('cdp_id', 'Unexpected browser reply ID.'));
    check(messages === 2, 'Missing CDP request');
    console.log('CDP: Browser.getVersion id=7 twice, reply IDs 7 and 8');
} finally {
    for (const server of servers) {
        for (const client of server.clients ?? []) client.terminate();
        server.closeAllConnections?.();
        await new Promise(done => server.close(done));
    }
    for (const child of daemons.reverse()) {
        if (child.exitCode !== null || child.signalCode !== null || !child.pid) continue;
        const exit = once(child, 'exit');
        child.kill();
        const timer = setTimeout(() => child.kill('SIGKILL'), 2000);
        await exit;
        clearTimeout(timer);
    }
    rmSync(cwd, { recursive: true, force: true });
    check(!existsSync(cwd), 'Fixture cleanup failed');
    console.log(`Closed ${servers.length} listeners, stopped ${daemons.length} daemons, removed private storage`);
}
