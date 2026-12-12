import net from 'node:net';
import { parsePortSpec, parseNmapXml, tcpConnectScan, MAX_FALLBACK_PORTS } from '../../src/intel/nmapScanner.js';
import { validateOutputPath } from '../../src/cli.js';
import { toCsv, formatOpenPorts } from '../../src/exporters.js';
import { renderHtmlReport } from '../../src/output/html.js';
import { renderText } from '../../src/output.js';

describe('nmapScanner - parsePortSpec', () => {
  test('parses lists and ranges, de-duplicated and sorted', () => {
    expect(parsePortSpec('443,80,8000-8002,80')).toEqual([80, 443, 8000, 8001, 8002]);
  });
  test('"-" means all ports', () => {
    expect(parsePortSpec('-').length).toBe(65535);
  });
  test('rejects malformed or out-of-range specs', () => {
    expect(() => parsePortSpec('')).toThrow();
    expect(() => parsePortSpec('0')).toThrow();
    expect(() => parsePortSpec('70000')).toThrow();
    expect(() => parsePortSpec('90-80')).toThrow();
    expect(() => parsePortSpec('80;rm -rf /')).toThrow();
  });
});

describe('nmapScanner - parseNmapXml', () => {
  const xml = `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -p 22,80,443 -oX - example.test" version="7.94">
  <host>
    <status state="up"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.25"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
</nmaprun>`;

  test('keeps only open ports, with service details', () => {
    const r = parseNmapXml(xml);
    expect(r.scanner).toBe('nmap');
    expect(r.version).toBe('7.94');
    expect(r.hosts).toHaveLength(1);
    expect(r.hosts[0].address).toBe('192.0.2.10');
    expect(r.hosts[0].ports.map((p) => p.portid)).toEqual(['80', '443']);
    expect(r.hosts[0].ports[0]).toMatchObject({ service: 'http', product: 'nginx', version: '1.25' });
  });

  test('a single host and single port still come back as arrays', () => {
    const one = `<nmaprun version="7.94"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/>
      <ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host></nmaprun>`;
    const r = parseNmapXml(one);
    expect(r.hosts[0].ports).toHaveLength(1);
  });

  test('garbage input returns an empty result instead of throwing', () => {
    expect(parseNmapXml('not xml at all').hosts).toEqual([]);
  });
});

describe('nmapScanner - built-in TCP fallback', () => {
  test('reports exactly the ports the probe says are open', async () => {
    const probe = async (_addr, port) => port === 443 || port === 8080;
    const r = await tcpConnectScan('192.0.2.5', '80,443,8080', { probe });
    expect(r.scanner).toBe('node-tcp');
    expect(r.hosts[0].address).toBe('192.0.2.5');
    expect(r.hosts[0].ports.map((p) => p.portid)).toEqual(['443', '8080']);
  });

  test('refuses port lists above the safety cap', async () => {
    await expect(tcpConnectScan('192.0.2.5', `1-${MAX_FALLBACK_PORTS + 1}`, { probe: async () => false })).rejects.toThrow(
      /capped/
    );
  });

  test('detects a real listening port on localhost', async () => {
    const server = net.createServer((s) => s.destroy());
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();
    try {
      const r = await tcpConnectScan('127.0.0.1', String(port), { connectTimeoutMs: 1000 });
      expect(r.hosts[0].ports.map((p) => p.portid)).toEqual([String(port)]);
    } finally {
      await new Promise((r) => server.close(r));
    }
  });
});

describe('cli.js - validateOutputPath', () => {
  test('catches a bare format name passed as a file name', () => {
    expect(validateOutputPath('json')).toMatch(/report\.json/);
    expect(validateOutputPath('CSV')).toMatch(/report\.csv/);
  });
  test('accepts real file names and stdout', () => {
    expect(validateOutputPath('report.json')).toBeNull();
    expect(validateOutputPath('-')).toBeNull();
    expect(validateOutputPath(undefined)).toBeNull();
  });
});

describe('port-scan results in exporters', () => {
  const result = {
    target: 'https://example.test',
    ok: true,
    http: {
      wafs: [],
      reasons: [{ category: 'X', message: 'Matched header "server" (value: "<img src=x onerror=alert(1)>")' }]
    },
    confidence: 0,
    risk: 'Low',
    discrepancies: [],
    nmapScan: {
      scanner: 'nmap',
      hosts: [{ address: '192.0.2.10', ports: [{ portid: '443', service: 'https' }, { portid: '8080', service: '' }] }]
    }
  };

  test('formatOpenPorts', () => {
    expect(formatOpenPorts(result.nmapScan)).toEqual(['443/https', '8080']);
    expect(formatOpenPorts(null)).toEqual([]);
  });

  test('CSV includes engine, IP and open ports', () => {
    const row = toCsv([result]).split('\n')[1];
    expect(row).toContain('"nmap","192.0.2.10","443/https|8080"');
  });

  test('HTML report shows ports and escapes target-controlled detection reasons', () => {
    const html = renderHtmlReport([result], {});
    expect(html).toContain('443/https');
    expect(html).not.toContain('<img src=x');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
  });

  test('text output shows a Ports line', () => {
    expect(renderText([result], { useColors: false })).toContain('Ports  : 443/https, 8080 [nmap]');
  });
});
