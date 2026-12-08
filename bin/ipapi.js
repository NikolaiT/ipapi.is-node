#!/usr/bin/env node
'use strict';

const dns = require('node:dns').promises;
const { createClient, extractIps, summarizeTriage, isPrivate, normalize } = require('..');

const HELP = `ipapi — IP intelligence CLI for ipapi.is (https://ipapi.is/)

Usage:
  ipapi [IP|ASN] [options]        Look up one IP, AS number, or your own IP
  ipapi triage [IP ...]           Extract & triage IPs from args or stdin logs
  ipapi domain <hostname>         Resolve A/AAAA records and enrich each IP
  ipapi asn <AS15169>             Summarize ASN metadata and prefix counts

Options:
  --toon              Output Token-Oriented Object Notation (ideal for LLMs)
  --json              Output JSON (default for single lookups)
  --csv | --text      Output CSV or plain text
  --check             Print block verdict; exit 2 if blocked
  --block <flags>     Comma-separated flags for --check (default: vpn,proxy,tor)
  --prefixes [N]      Include up to N prefixes in \`asn\` output (default: 10)
  --key <key>         API key (defaults to $IPAPI_KEY; ro_* lookup-only key supported)
  --base-url <url>    API base URL (defaults to $IPAPI_BASE_URL or https://api.ipapi.is/)
  -h, --help          Show this help
`;

function parseArgs(argv) {
  const opts = { positional: [], format: null, check: false, block: null, prefixes: 10, showPrefixes: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '--toon') opts.format = 'toon';
    else if (a === '--json') opts.format = 'json';
    else if (a === '--csv') opts.format = 'csv';
    else if (a === '--text') opts.format = 'text';
    else if (a === '--check') opts.check = true;
    else if (a === '--key') opts.key = argv[++i];
    else if (a === '--base-url') opts.baseUrl = argv[++i];
    else if (a === '--block') opts.block = String(argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    else if (a === '--prefixes') {
      opts.showPrefixes = true;
      if (argv[i + 1] && /^\d+$/.test(argv[i + 1])) opts.prefixes = Number(argv[++i]);
    } else if (a.startsWith('-')) {
      throw new Error(`Unknown option: ${a}`);
    } else {
      opts.positional.push(a);
    }
  }
  return opts;
}

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

function formatTriageText(summary, skippedCount) {
  const lines = [];
  const add = (label, items, fmt) => {
    if (!items.length) return;
    lines.push(`${label} (${items.length}):`);
    for (const item of items) lines.push(`  - ${fmt(item)}`);
  };
  const base = (x) => [x.ip, x.country, x.org || x.asn, x.hostname].filter(Boolean).join(' | ');
  add('Tor exits', summary.tor, base);
  for (const [svc, items] of Object.entries(summary.vpn)) add(`VPN: ${svc}`, items, base);
  add('Open proxies', summary.proxy, base);
  add('Known abusers', summary.abuser, (x) => `${base(x)}${x.sources ? ` [feeds: ${x.sources}]` : ''}`);
  add('Crawlers / bots', summary.crawler, (x) => `${x.bot}: ${base(x)}`);
  add('Managed egress (SWG / Relay / Satellite)', summary.egress_service, (x) => `${x.provider} (${x.type}): ${base(x)}`);
  add('Datacenters / hosting', summary.datacenter, (x) => `${x.datacenter || 'Hosting'}: ${base(x)}`);
  add('Mobile / satellite (CGNAT — avoid hard IP bans)', summary.mobile_or_satellite, base);
  add('Residential / ISP / other', summary.residential_or_other, base);
  if (skippedCount) lines.push(`Skipped private/bogon IPs: ${skippedCount}`);
  return lines.join('\n') || 'No public IP addresses found.';
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write(HELP);
    return;
  }

  const client = createClient({
    ...(opts.key !== undefined ? { key: opts.key } : {}),
    ...(opts.baseUrl ? { baseUrl: opts.baseUrl } : {}),
    timeoutMs: 10000,
  });

  const [cmd, ...rest] = opts.positional;

  if (cmd === 'triage') {
    const input = [...rest, await readStdin()].join('\n');
    const { publicIps, privateIps } = extractIps(input);
    if (!publicIps.length) {
      process.stdout.write(opts.format === 'json'
        ? `${JSON.stringify({ publicCount: 0, skippedPrivate: privateIps.length, groups: {} }, null, 2)}\n`
        : `No public IP addresses found${privateIps.length ? ` (skipped ${privateIps.length} private/bogon)` : ''}.\n`);
      return;
    }
    if (opts.format === 'toon' || opts.format === 'csv' || opts.format === 'text') {
      const chunks = [];
      for (let i = 0; i < publicIps.length; i += 1000) {
        chunks.push(await client.lookupRaw(publicIps.slice(i, i + 1000), { format: opts.format }));
      }
      process.stdout.write(`${chunks.join('\n')}\n`);
      return;
    }
    const results = await client.lookupMany(publicIps);
    const groups = summarizeTriage(results);
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify({ publicCount: publicIps.length, skippedPrivate: privateIps.length, groups, results }, null, 2)}\n`);
    } else {
      process.stdout.write(`${formatTriageText(groups, privateIps.length)}\n`);
    }
    return;
  }

  if (cmd === 'domain') {
    const host = rest[0];
    if (!host) throw new Error('Usage: ipapi domain <hostname>');
    const records = await dns.lookup(host, { all: true });
    const ips = [...new Set(records.map((r) => normalize(r.address)))];
    const pub = ips.filter((ip) => !isPrivate(ip));
    if (!pub.length) {
      process.stdout.write(`${JSON.stringify({ domain: host, ips, note: 'All resolved addresses are private.' }, null, 2)}\n`);
      return;
    }
    const results = pub.length === 1 ? { [pub[0]]: await client.lookup(pub[0]) } : await client.lookupMany(pub);
    process.stdout.write(`${JSON.stringify({ domain: host, ips, results }, null, 2)}\n`);
    return;
  }

  if (cmd === 'asn') {
    const raw = rest[0];
    if (!raw) throw new Error('Usage: ipapi asn <AS15169>');
    const asnQuery = /^as\d+$/i.test(raw) ? raw.toUpperCase() : `AS${raw.replace(/\D/g, '')}`;
    const data = await client.lookup(asnQuery);
    const v4 = Array.isArray(data.prefixes) ? data.prefixes : [];
    const v6 = Array.isArray(data.prefixesIPv6) ? data.prefixesIPv6 : [];
    const out = {
      ...data,
      prefixes_count: v4.length,
      prefixesIPv6_count: v6.length,
      prefixes: opts.showPrefixes ? v4.slice(0, opts.prefixes) : v4.slice(0, 10),
      prefixesIPv6: opts.showPrefixes ? v6.slice(0, opts.prefixes) : v6.slice(0, 10),
    };
    process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
    return;
  }

  const target = cmd || '';
  if (opts.check) {
    if (!target) throw new Error('Usage: ipapi <IP> --check');
    const verdict = await client.check(target, opts.block ? { block: opts.block } : undefined);
    process.stdout.write(`${JSON.stringify(verdict, null, 2)}\n`);
    if (verdict.blocked) process.exitCode = 2;
    return;
  }

  if (opts.format && opts.format !== 'json') {
    const raw = await client.lookupRaw(target, { format: opts.format });
    process.stdout.write(`${raw.trimEnd()}\n`);
    return;
  }

  const data = await client.lookup(target);
  process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
}

main().catch((err) => {
  process.stderr.write(`${err.message}\n`);
  process.exit(1);
});
