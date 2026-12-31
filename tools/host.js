#!/usr/bin/env node
const dgram = require('dgram');
const fs = require('fs');
const https = require('https');
const net = require('net');
const os = require('os');
const path = require('path');
const { parseArgs } = require('util');

const rawArgs = process.argv.slice(2);

const useColor =
  Boolean(process.stdout.isTTY) &&
  !('NO_COLOR' in process.env) &&
  !rawArgs.includes('--no-color');

const ANSI = {
  bold: '1',
  dim: '2',
  red: '31',
  green: '32',
  yellow: '33',
  cyan: '36',
};

function paint(text, ...styles) {
  if (!useColor || styles.length === 0) return String(text);
  return styles.map((style) => `\x1b[${ANSI[style]}m`).join('') + text + '\x1b[0m';
}

function printHelp() {
  console.log(`${paint('Usage: host.js --ip <host LAN address> [options]', 'bold', 'cyan')}

Serves the ElNino page over HTTPS and spoofs PlayStation DNS to this machine.
Run with root privileges to bind ports 53 and 443.

${paint('Options:', 'bold')}
  --ip <addr>              LAN IPv4 address to bind and answer with (required)
  --port <n>               HTTPS TCP port (default: 443)
  --dns-port <n>           DNS UDP port (default: 53)
  --upstream <addr>        upstream DNS resolver (default: 8.8.8.8)
  --no-block-psn           answer PlayStation/Sony domains with --ip instead of NXDOMAIN
  --root <dir>             repository root to serve (default: .)
  --cert <path>            combined certificate + private key PEM
                           (default: <root>/certs/localhost.pem)
  --log <path>             append logs to this file
  --payloads <files>       comma-separated ELF files to send to the console's
                           ELF loader on TCP 9021 after the User's Guide opens
  --payload-delay <sec>    seconds to wait before each payload (default: 2)
  --no-color               disable colored output
  -h, --help               show this help and exit`);
}

if (rawArgs.includes('--help') || rawArgs.includes('-h')) {
  printHelp();
  process.exit(0);
}

const options = {
  root: { type: 'string', default: '.' },
  ip: { type: 'string' },
  port: { type: 'string', default: '443' },
  'dns-port': { type: 'string', default: '53' },
  upstream: { type: 'string', default: '8.8.8.8' },
  'no-block-psn': { type: 'boolean', default: false },
  cert: { type: 'string' },
  log: { type: 'string' },
  payloads: { type: 'string' },
  'payload-delay': { type: 'string', default: '2' },
  'no-color': { type: 'boolean', default: false },
};
const { values: args } = parseArgs({ options, args: rawArgs, allowPositionals: false });
function fail(message) {
  console.error(paint(message, 'red'));
  process.exit(1);
}
if (!args.ip) {
  fail('missing --ip <host LAN address>');
}
if (!net.isIPv4(args.ip)) {
  fail(`invalid --ip <host LAN address>: ${args.ip}`);
}
const root = path.resolve(args.root);
const ip = args.ip;
const port = Number(args.port);
const dnsPort = Number(args['dns-port']);
const upstream = args.upstream;
const blockPsn = !args['no-block-psn'];
const certPath = args.cert || path.join(root, 'certs', 'localhost.pem');
const logFile = args.log || null;
const payloadDelayMs = Number(args['payload-delay']) * 1000;
if (!Number.isFinite(payloadDelayMs) || payloadDelayMs < 0) {
  fail('invalid --payload-delay');
}
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  fail('invalid --port');
}
if (!Number.isInteger(dnsPort) || dnsPort < 1 || dnsPort > 65535) {
  fail('invalid --dns-port');
}

const PAYLOAD_PORT = 9021;
const PAYLOAD_CONNECT_TIMEOUT_MS = 5000;
const PAYLOAD_RETRY_INTERVAL_MS = 2000;
const PAYLOAD_RETRY_TIMEOUT_MS = 180000;

function expandHome(value) {
  if (value === '~') return os.homedir();
  if (value.startsWith('~/')) return path.join(os.homedir(), value.slice(2));
  return value;
}

let payloadFiles = null;
if (args.payloads !== undefined) {
  payloadFiles = args.payloads
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .map((entry) => path.resolve(expandHome(entry)));
  if (payloadFiles.length === 0) {
    fail('--payloads requires at least one file');
  }
  for (const file of payloadFiles) {
    try {
      if (!fs.statSync(file).isFile()) {
        throw new Error('not a file');
      }
    } catch (error) {
      fail(`payload file not found: ${file}`);
    }
  }
}

const MIME = {
  '.css': 'text/css; charset=utf-8',
  '.elf': 'application/octet-stream',
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
};

function log(message, style) {
  const timestamp = new Date().toISOString();
  const prefix = `[${timestamp}]`;
  const line = `${prefix} ${message}`;
  if (useColor) {
    let body = message;
    if (typeof style === 'function') {
      body = style(message);
    } else if (Array.isArray(style)) {
      body = paint(message, ...style);
    } else if (style) {
      body = paint(message, style);
    }
    console.log(`${paint(prefix, 'dim')} ${body}`);
  } else {
    console.log(line);
  }
  if (logFile) {
    fs.appendFileSync(logFile, line + '\n');
  }
}

// --- DNS policy ------------------------------------------------------------

// Explicitly whitelisted hosts bypass BLOCK_PATTERNS and are forwarded upstream.
const WHITELIST_HOSTS = [];
// Domains always resolved to this machine (the PS5 Users Guide manual hosts).
const ALLOWED_HOSTS = ['manuals.playstation.net', 'manuals.playstation.sony.com'];
// Label-aware block patterns for Sony/PlayStation domains.
const BLOCK_PATTERNS = ['playstation', 'sonyentertainmentnetwork', 'sony.com', 'scea'];

const UPSTREAM_PORT = 53;
const UPSTREAM_TIMEOUT_MS = 3000;
const DNS_TTL = 300;
const QTYPE_A = 1;
const QCLASS_IN = 1;

function normalizeHost(entry) {
  let value = String(entry || '').trim();
  if (!value) return '';
  try {
    value = value.includes('://')
      ? new URL(value).hostname
      : new URL('//' + value).hostname;
  } catch (error) {}
  return value.replace(/\.$/, '').toLowerCase();
}

const WHITELIST_SET = new Set(WHITELIST_HOSTS.map(normalizeHost).filter(Boolean));
const ALLOWED_SET = new Set(ALLOWED_HOSTS.map(normalizeHost).filter(Boolean));

function hostMatches(name, host) {
  return name === host || name.endsWith('.' + host);
}

function matchesPattern(name, pattern) {
  const labels = name.split('.');
  const pat = pattern.split('.');
  if (pat.length > labels.length) return false;
  for (let i = 0; i <= labels.length - pat.length; i += 1) {
    let matched = true;
    for (let j = 0; j < pat.length; j += 1) {
      if (labels[i + j] !== pat[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}

function readDnsName(message, offset) {
  const labels = [];
  let position = offset;
  let endOffset = null;
  let jumps = 0;
  while (true) {
    if (position >= message.length) {
      throw new Error('truncated name');
    }
    const length = message[position];
    if (length === 0) {
      position += 1;
      break;
    }
    if ((length & 0xc0) === 0xc0) {
      if (position + 1 >= message.length) {
        throw new Error('truncated pointer');
      }
      if (endOffset === null) {
        endOffset = position + 2;
      }
      jumps += 1;
      if (jumps > 16) {
        throw new Error('compression loop');
      }
      position = ((length & 0x3f) << 8) | message[position + 1];
      continue;
    }
    if (length & 0xc0) {
      throw new Error('unsupported label');
    }
    if (position + 1 + length > message.length) {
      throw new Error('truncated label');
    }
    const label = message
      .subarray(position + 1, position + 1 + length)
      .toString('latin1')
      .toLowerCase();
    labels.push(label);
    position += length + 1;
  }
  return {
    name: labels.join('.'),
    endOffset: endOffset === null ? position : endOffset,
  };
}

function parseDnsQuery(message) {
  if (message.length < 12) {
    throw new Error('short header');
  }
  const id = Buffer.from(message.subarray(0, 2));
  const flags = message.readUInt16BE(2);
  const qdcount = message.readUInt16BE(4);
  if (qdcount < 1) {
    throw new Error('no questions');
  }
  let offset = 12;
  const questions = [];
  for (let i = 0; i < qdcount; i += 1) {
    const parsed = readDnsName(message, offset);
    if (parsed.endOffset + 4 > message.length) {
      throw new Error('truncated question');
    }
    const qtype = message.readUInt16BE(parsed.endOffset);
    const qclass = message.readUInt16BE(parsed.endOffset + 2);
    questions.push({ name: parsed.name, qtype, qclass });
    offset = parsed.endOffset + 4;
  }
  return { id, flags, qdcount, questions, end: offset };
}

function encodeDnsName(name) {
  const parts = [];
  for (const label of name.split('.')) {
    if (!label) continue;
    const bytes = Buffer.from(label, 'latin1');
    parts.push(Buffer.from([bytes.length]), bytes);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function buildSoaRecord(name) {
  const mname = encodeDnsName('ns.' + name);
  const rname = encodeDnsName('root.' + name);
  const fields = Buffer.alloc(20);
  fields.writeUInt32BE(1, 0);
  fields.writeUInt32BE(600, 4);
  fields.writeUInt32BE(600, 8);
  fields.writeUInt32BE(86400, 12);
  fields.writeUInt32BE(60, 16);
  const rdata = Buffer.concat([mname, rname, fields]);
  const header = Buffer.alloc(10);
  header.writeUInt16BE(6, 0); // SOA
  header.writeUInt16BE(QCLASS_IN, 2);
  header.writeUInt32BE(60, 4);
  header.writeUInt16BE(rdata.length, 8);
  return Buffer.concat([encodeDnsName(name), header, rdata]);
}

function buildDnsResponse(query, questionBytes, options = {}) {
  const answerIp = options.ip || null;
  const rcode = options.rcode || 0;
  const soaName = options.soaName || null;
  let answer = Buffer.alloc(0);
  let authority = Buffer.alloc(0);
  let ancount = 0;
  let nscount = 0;

  if (answerIp && rcode === 0) {
    const record = Buffer.alloc(16);
    record.writeUInt16BE(0xc00c, 0);
    record.writeUInt16BE(QTYPE_A, 2);
    record.writeUInt16BE(QCLASS_IN, 4);
    record.writeUInt32BE(DNS_TTL, 6);
    record.writeUInt16BE(4, 10);
    answerIp
      .split('.')
      .forEach((part, index) => record.writeUInt8(Number(part), 12 + index));
    answer = record;
    ancount = 1;
  }
  if (soaName) {
    authority = buildSoaRecord(soaName);
    nscount = 1;
  }

  const flags = 0x8000 | (query.flags & 0x7900) | 0x0080 | (rcode & 0x0f);
  const header = Buffer.alloc(12);
  query.id.copy(header, 0);
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(query.questions.length, 4);
  header.writeUInt16BE(ancount, 6);
  header.writeUInt16BE(nscount, 8);
  header.writeUInt16BE(0, 10);
  return Buffer.concat([header, questionBytes, answer, authority]);
}

function forwardDns(message) {
  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    let settled = false;
    let timer = null;
    const finish = (response) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try {
        socket.close();
      } catch (error) {}
      resolve(response);
    };
    timer = setTimeout(() => finish(null), UPSTREAM_TIMEOUT_MS);
    socket.once('message', (response) => finish(response));
    socket.once('error', () => finish(null));
    socket.send(message, UPSTREAM_PORT, upstream, (error) => {
      if (error) finish(null);
    });
  });
}

async function handleDnsMessage(message, rinfo, udp) {
  let query;
  try {
    query = parseDnsQuery(message);
  } catch (error) {
    return;
  }
  if (query.flags & 0x8000) {
    return;
  }
  if (query.questions.some((question) => question.qclass !== QCLASS_IN)) {
    return;
  }
  const first = query.questions[0];
  const questionBytes = message.subarray(12, query.end);
  const name = first.name;
  const send = (response, verdict) => {
    udp.send(response, rinfo.port, rinfo.address);
    let style = 'green';
    if (verdict === 'NXDOMAIN' || verdict === 'NODATA') {
      style = 'yellow';
    } else if (String(verdict).startsWith('ERROR')) {
      style = 'red';
    } else if (String(verdict).startsWith('forwarded')) {
      style = 'cyan';
    }
    log(`dns ${rinfo.address} ${name} type=${first.qtype} -> ${verdict}`, style);
  };

  if (ALLOWED_SET.has(name)) {
    if (first.qtype === QTYPE_A) {
      send(buildDnsResponse(query, questionBytes, { ip }), ip);
    } else {
      send(buildDnsResponse(query, questionBytes), 'NODATA');
    }
    return;
  }

  if ([...WHITELIST_SET].some((host) => hostMatches(name, host))) {
    const response = await forwardDns(message);
    if (response) {
      udp.send(response, rinfo.port, rinfo.address);
      log(
        `dns ${rinfo.address} ${name} type=${first.qtype} -> forwarded via ${upstream}`,
        'cyan'
      );
    } else {
      send(
        buildDnsResponse(query, questionBytes, { rcode: 2 }),
        `ERROR(${upstream})`
      );
    }
    return;
  }

  if (BLOCK_PATTERNS.some((pattern) => matchesPattern(name, pattern))) {
    if (blockPsn) {
      send(
        buildDnsResponse(query, questionBytes, { rcode: 3, soaName: name }),
        'NXDOMAIN'
      );
    } else if (first.qtype === QTYPE_A) {
      send(buildDnsResponse(query, questionBytes, { ip }), ip);
    } else {
      send(buildDnsResponse(query, questionBytes), 'NODATA');
    }
    return;
  }

  const response = await forwardDns(message);
  if (response) {
    udp.send(response, rinfo.port, rinfo.address);
    log(
      `dns ${rinfo.address} ${name} type=${first.qtype} -> forwarded via ${upstream}`,
      'cyan'
    );
  } else {
    send(
      buildDnsResponse(query, questionBytes, { rcode: 2 }),
      `ERROR(${upstream})`
    );
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sendFileOnce(host, file) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let connectTimer = null;
    let stream = null;
    const sock = net.createConnection({ host, port: PAYLOAD_PORT });

    const finish = (error) => {
      if (settled) return;
      settled = true;
      if (connectTimer) clearTimeout(connectTimer);
      if (error) {
        if (stream) {
          try {
            stream.destroy();
          } catch (ignore) {}
        }
        sock.destroy();
        reject(error);
        return;
      }
      resolve();
    };

    connectTimer = setTimeout(() => {
      finish(new Error('connect timeout'));
    }, PAYLOAD_CONNECT_TIMEOUT_MS);

    sock.once('error', (error) => finish(error));
    sock.once('close', () => {
      if (!settled) finish(new Error('connection closed before upload completed'));
    });
    sock.once('connect', () => {
      clearTimeout(connectTimer);
      connectTimer = null;
      stream = fs.createReadStream(file);
      stream.once('error', (error) => finish(error));
      sock.once('finish', () => {
        sock.destroy();
        finish();
      });
      stream.pipe(sock);
    });
  });
}

async function sendPayload(host, file) {
  const name = path.basename(file);
  const size = fs.statSync(file).size;
  const deadline = Date.now() + PAYLOAD_RETRY_TIMEOUT_MS;
  let lastError = null;

  while (Date.now() < deadline) {
    try {
      await sendFileOnce(host, file);
      log(
        `payload sent ${name} (${size} bytes) -> ${host}:${PAYLOAD_PORT}`,
        'green'
      );
      return true;
    } catch (error) {
      lastError = error;
      if (Date.now() >= deadline) break;
      await sleep(PAYLOAD_RETRY_INTERVAL_MS);
    }
  }

  log(
    `payload failed ${name} -> ${host}:${PAYLOAD_PORT}: ` +
      `${(lastError && lastError.message) || lastError}`,
    'red'
  );
  return false;
}

async function runPayloadUpload(host) {
  for (const file of payloadFiles) {
    await sleep(payloadDelayMs);
    const ok = await sendPayload(host, file);
    if (!ok) {
      log('payload upload stopped.', 'red');
      return;
    }
  }
  log(`all payloads sent -> ${host}:${PAYLOAD_PORT}`, 'green');
}

let payloadUploadStarted = false;

function maybeStartPayloadUpload(remoteAddress) {
  if (!payloadFiles || payloadFiles.length === 0 || payloadUploadStarted) {
    return;
  }
  const host = (remoteAddress || '').replace(/^::ffff:/, '');
  if (!host || host.startsWith('127.') || host === '::1') {
    log(`skipping payload upload to loopback address ${remoteAddress}`, 'yellow');
    return;
  }
  payloadUploadStarted = true;
  log(
    `starting payload upload to ${host}:${PAYLOAD_PORT} ` +
      `(${payloadFiles.length} file(s), ${payloadDelayMs / 1000}s delay before each)`,
    'cyan'
  );
  runPayloadUpload(host).catch((error) => {
    log(`payload upload error: ${(error && error.message) || error}`, 'red');
  });
}

function resolveFile(pathname) {
  const candidates = [];
  const stripped = pathname.replace(/^\/document\/[^/]+\/ps5/, '/document/en/ps5');
  if (stripped.startsWith('/document/')) {
    candidates.push(path.join(root, stripped));
    candidates.push(path.join(root, stripped.slice('/document/'.length)));
  } else {
    candidates.push(path.join(root, stripped));
  }
  const shortPath = stripped.replace(/^\/document\/en\/ps5(?=\/|$)/, '') || '/';
  candidates.push(path.join(root, shortPath));
  for (const candidate of candidates) {
    const resolved = path.resolve(candidate);
    if (resolved !== root && !resolved.startsWith(root + path.sep)) {
      continue;
    }
    try {
      const stat = fs.statSync(resolved);
      if (stat.isFile()) {
        return resolved;
      }
      if (stat.isDirectory()) {
        const index = path.join(resolved, 'index.html');
        if (fs.existsSync(index) && fs.statSync(index).isFile()) {
          return index;
        }
      }
    } catch (error) {}
  }
  return null;
}

const server = https.createServer(
  { key: fs.readFileSync(certPath), cert: fs.readFileSync(certPath) },
  (req, res) => {
    let pathname;
    try {
      pathname = decodeURIComponent(new URL(req.url, 'https://localhost').pathname);
    } catch (error) {
      log(`${req.method} ${req.url} 400`, 'yellow');
      res.writeHead(400);
      res.end('bad request');
      return;
    }
    if (req.method === 'POST') {
      const chunks = [];
      let size = 0;
      req.on('data', (chunk) => {
        size += chunk.length;
        if (size <= 65536) {
          chunks.push(chunk);
        }
      });
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8').replace(/\s+/g, ' ').slice(0, 800);
        log(
          `POST ${req.url} ${size} ${body}`,
          (text) => text.replace(/^POST/, paint('POST', 'bold', 'cyan'))
        );
        res.writeHead(204);
        res.end();
      });
      return;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      log(`${req.method} ${req.url} 405`, 'yellow');
      res.writeHead(405);
      res.end('method not allowed');
      return;
    }
    const file = resolveFile(pathname);
    if (!file) {
      log(`${req.method} ${pathname} 404`, 'yellow');
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('not found');
      return;
    }
    const stat = fs.statSync(file);
    log(`${req.method} ${pathname} 200 ${path.relative(root, file)}`, 'green');
    res.writeHead(200, {
      'Cache-Control': 'no-store',
      'Content-Length': stat.size,
      'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
    });
    if (pathname.startsWith('/document/')) {
      maybeStartPayloadUpload(req.socket.remoteAddress);
    }
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(file).pipe(res);
  }
);

server.on('error', (error) => {
  log(`https bind failed on ${ip}:${port}: ${error.message}`, 'red');
  process.exit(1);
});

server.listen(port, ip, () => {
  log(`https ${ip}:${port} root=${root}`, ['cyan', 'bold']);
  if (payloadFiles) {
    log(
      `payloads: ${payloadFiles.length} file(s), delay ${payloadDelayMs / 1000}s ` +
        `-> console tcp/${PAYLOAD_PORT} after Users Guide opens`,
      'cyan'
    );
  }
});

const udp = dgram.createSocket({ type: 'udp4', reuseAddr: true });
udp.on('message', (message, rinfo) => {
  handleDnsMessage(message, rinfo, udp).catch((error) => {
    log(`dns error ${(error && error.message) || error}`, 'red');
  });
});
udp.on('error', (error) => {
  log(`dns bind failed on ${ip}:${dnsPort}: ${error.message}`, 'red');
  process.exit(1);
});
udp.bind(dnsPort, ip, () => {
  log(
    `dns ${ip}:${dnsPort} spoof ${[...ALLOWED_SET].join(', ')} -> ${ip}; ` +
      `sony blocked ${blockPsn ? 'on' : 'off'}; upstream=${upstream}`,
    ['cyan', 'bold']
  );
});
