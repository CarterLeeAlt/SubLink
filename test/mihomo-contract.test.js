import { describe, it, expect } from 'vitest';
import yaml from 'js-yaml';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';

const builder = input => new ClashConfigBuilder(input, ['Non-China'], [], null, 'zh-CN', 'clash-astra/1.8.2 mihomo/v1.19.33');
const native = {
    name: 'Synthetic VLESS', type: 'vless', server: 'example.invalid', port: 443,
    uuid: '00000000-0000-0000-0000-000000000001', tls: true,
    network: 'http', 'http-opts': { method: 'GET', path: ['/t'], headers: { Host: ['example.invalid'] } },
    alpn: ['h2'], 'client-fingerprint': 'firefox', tfo: true, 'packet-encoding': 'xudp',
    'ech-opts': { enable: false },
};

describe('Mihomo v1.19.33 generation contract', () => {
    it('preserves native nodes without a lossy intermediate representation', async () => {
        const output = yaml.load(await builder(yaml.dump({ proxies: [native] })).build());
        expect(output.proxies).toEqual([native]);
    });
    it('does not silently turn Hysteria 1 into Hysteria 2', async () => {
        const hy = { name: 'HY1', type: 'hysteria', server: 'example.invalid', port: 443, 'auth-str': 'synthetic', up: '10 Mbps', down: '20 Mbps', alpn: ['hysteria'] };
        const output = yaml.load(await builder(yaml.dump({ proxies: [hy] })).build());
        expect(output.proxies[0]).toEqual(hy);
    });
    it('rejects empty input and invalid protocol sources instead of a direct-only success', async () => {
        await expect(builder('not-a-subscription').build()).rejects.toThrow();
        await expect(builder('proxies: []').build()).rejects.toThrow();
    });
    it('retains native provider-only configuration', async () => {
        const provider = { type: 'inline', payload: [{ name: 'Local', type: 'socks5', server: '127.0.0.1', port: 9 }] };
        const output = yaml.load(await builder(yaml.dump({ 'proxy-providers': { p: provider } })).build());
        expect(output['proxy-providers'].p).toEqual(provider);
    });
    it('does not emit unsupported native protocols', async () => {
        await expect(builder('proxies: [{name: bad, type: fictional, server: example.invalid, port: 443}]').build()).rejects.toThrow();
    });
    it('preserves VMess URI ALPN and client fingerprint', async () => {
        const value = { v: '2', ps: 'VM', add: 'example.invalid', port: 443, id: native.uuid, aid: 0, net: 'tcp', type: 'http', host: 'front.example.invalid', headers: { Host: [], X: ['1'] }, tls: 'tls', alpn: 'h2,http/1.1', fp: 'firefox', allowInsecure: '0', insecure: '1' };
        const output = yaml.load(await builder(`vmess://${btoa(JSON.stringify(value))}`).build());
        expect(output.proxies[0].alpn).toEqual(['h2', 'http/1.1']);
        expect(output.proxies[0]['client-fingerprint']).toBe('firefox');
        expect(output.proxies[0]['skip-cert-verify']).toBe(false);
        expect(output.proxies[0]['http-opts'].headers).toEqual({ Host: ['front.example.invalid'], X: ['1'] });
        const explicitHost = { ...value, headers: { host: ['override.example.invalid'] } };
        const { SingboxConfigBuilder } = await import('../src/builders/SingboxConfigBuilder.js');
        const sb = await new SingboxConfigBuilder(`vmess://${btoa(JSON.stringify(explicitHost))}`, [], [], null, 'en-US', 'test', false, false, undefined, undefined, '1.14').build();
        const vmOutbound = sb.outbounds.find(o => o.type === 'vmess');
        expect(vmOutbound.transport.headers).toEqual({ host: ['override.example.invalid'] });
        expect(vmOutbound.transport.host).toBeUndefined();
    });
    it('requires an explicit supported Hysteria1 path instead of protocol aliasing', async () => {
        await expect(builder('hysteria://synthetic@example.invalid:443?upmbps=10&downmbps=20#HY1').build()).rejects.toThrow(/Hysteria 1|hysteria/i);
    });
    it('keeps provider download identity consistent with generation', () => {
        const item = builder('');
        item.providerUrls = ['https://example.invalid/sub'];
        const provider = Object.values(item.generateProxyProviders())[0];
        expect(provider.header['User-Agent']).toEqual([item.userAgent]);
    });
    it('maps the common VLESS XHTTP URI fields without losing host, path or mode', async () => {
        const output = yaml.load(await builder(`vless://${native.uuid}@example.invalid:443?type=xhttp&security=tls&host=example.invalid&path=%2Ftest&mode=auto&alpn=h2&fp=firefox#XHTTP`).build());
        expect(output.proxies[0]['xhttp-opts']).toEqual({ host: 'example.invalid', path: '/test', mode: 'auto' });
        expect(output.proxies[0].alpn).toEqual(['h2']);
        expect(output.proxies[0]['client-fingerprint']).toBe('firefox');
    });
    it('parses queryless links with fragments, trailing slash ports, and literal percent signs', async () => {
        const output = yaml.load(await builder([
            'trojan://synthetic@example.invalid:443#50%25-A',
            'trojan://synthetic@example.invalid:8443#50%-B',
            'hysteria2://synthetic@example.invalid:443/?sni=example.invalid#HY2-Slash',
        ].join('\n')).build());
        expect(output.proxies.map(p => [p.name, p.port])).toEqual([
            ['50%-A', 443],
            ['50%-B', 8443],
            ['HY2-Slash', 443],
        ]);
    });
    it('accepts Sing-Box JSON shadowsocks nodes with network: udp', async () => {
        const sb = JSON.stringify({
            outbounds: [{
                type: 'shadowsocks', tag: 'SB-UDP', server: 'example.invalid', server_port: 8388,
                method: 'aes-128-gcm', password: 'synthetic', network: 'udp'
            }]
        });
        const output = yaml.load(await builder(sb).build());
        expect(output.proxies).toHaveLength(1);
        expect(output.proxies[0].name).toBe('SB-UDP');
    });
    it('rejects untagged unsupported links and credential-less hysteria2 links in strict mode', async () => {
        const valid = 'trojan://synthetic@example.invalid:443#OK';
        await expect(builder(`${valid}\nvless://${native.uuid}@example.invalid:443?type=kcp&security=tls`).build()).rejects.toThrow(/Unsupported URI transport/);
        await expect(builder('hysteria2://example.invalid:443#no-auth').build()).rejects.toThrow(/Missing or invalid hysteria2 credentials/);
    });
    it('rejects unsupported XHTTP extra fields in Mihomo while letting sing-box drop the node', async () => {
        const { SingboxConfigBuilder } = await import('../src/builders/SingboxConfigBuilder.js');
        const extra = encodeURIComponent(JSON.stringify({ downloadSettings: { address: 'example.invalid' } }));
        const xhttp = `vless://${native.uuid}@example.invalid:443?type=xhttp&security=tls&sni=example.invalid&extra=${extra}#XHTTP`;
        const plain = `ss://${btoa('aes-128-gcm:pw')}@1.2.3.4:8388#SS`;
        await expect(builder(xhttp).build()).rejects.toThrow(/Unsupported XHTTP extra field/);
        const sb = await new SingboxConfigBuilder(`${xhttp}\n${plain}`, [], [], null, 'en-US', 'test', false, false, undefined, undefined, '1.14').build();
        expect(sb.outbounds.filter(o => o.server).map(o => o.tag)).toEqual(['SS']);
    });
});
