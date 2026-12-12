import { describe, expect, it } from 'vitest';
import yaml from 'js-yaml';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';
import { CLASH_CONFIG } from '../src/config/index.js';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { ProxyParser } from '../src/parsers/ProxyParser.js';

const REALITY_URI = 'vless://00000000-0000-4000-8000-000000000001@node.example.net:443?encryption=none&flow=xtls-rprx-vision&fp=chrome&pbk=TEST_PUBLIC_KEY&security=reality&sid=c94&sni=front.example.org&type=tcp';
const OPTION = 'support-x25519mlkem768';
const CASES = [
    ['true', true, true],
    ['false', false, false],
    ['1', true, true],
    ['0', false, false],
    ['TRUE', true, true],
    ['FALSE', false, false],
    [undefined, undefined, true],
    ['', undefined, true],
    ['invalid', undefined, true]
];

function realityUri(value) {
    return `${REALITY_URI}${value === undefined ? '' : `&${OPTION}=${value}`}#Reality`;
}

describe('VLESS Reality ML-KEM option', () => {
    it.each(CASES)('maps %s to parser=%s and Mihomo YAML=%s', async (value, expectedParsed, expectedClash) => {
        const uri = realityUri(value);
        const parsed = await ProxyParser.parse(uri);
        const builder = new ClashConfigBuilder(uri, 'minimal', [], null, 'en-US', 'mihomo/1.0');
        const config = yaml.load(await builder.build());

        expect(config.proxies).toHaveLength(1);
        expect(config.proxies[0]).toEqual({
            name: 'Reality',
            type: 'vless',
            server: 'node.example.net',
            port: 443,
            uuid: '00000000-0000-4000-8000-000000000001',
            tls: true,
            'client-fingerprint': 'chrome',
            servername: 'front.example.org',
            network: 'tcp',
            'reality-opts': {
                'public-key': 'TEST_PUBLIC_KEY',
                'short-id': 'c94',
                [OPTION]: expectedClash
            },
            tfo: false,
            'skip-cert-verify': false,
            udp: true,
            flow: 'xtls-rprx-vision'
        });
        if (expectedParsed === undefined) {
            expect(parsed.tls.reality).not.toHaveProperty('support_x25519mlkem768');
        } else {
            expect(parsed.tls.reality.support_x25519mlkem768).toBe(expectedParsed);
        }
    });

    it.each([
        ['vless', '00000000-0000-4000-8000-000000000001', true, true],
        ['vless', '00000000-0000-4000-8000-000000000001', false, false],
        ['vless', '00000000-0000-4000-8000-000000000001', undefined, true],
        ['trojan', undefined, true, true],
        ['trojan', undefined, false, false],
        ['trojan', undefined, undefined, true]
    ])('handles native Clash YAML input for %s when option is %s', async (type, uuid, inputVal, expected) => {
        const optLine = inputVal === undefined ? '' : `\n      ${OPTION}: ${inputVal}`;
        const input = `proxies:
  - name: Reality-YAML
    type: ${type}
    server: node.example.net
    port: 443
    ${uuid ? `uuid: ${uuid}` : 'password: test-password'}
    tls: true
    reality-opts:
      public-key: TEST_PUBLIC_KEY
      short-id: c94${optLine}`;
        const builder = new ClashConfigBuilder(input, 'minimal', [], null, 'en-US', 'mihomo/1.0');
        const config = yaml.load(await builder.build());

        expect(config.proxies[0]['reality-opts'][OPTION]).toBe(expected);
    });

    it('defaults missing support-x25519mlkem768 on native xhttp download-settings reality-opts while preserving explicit false', async () => {
        const input = `proxies:
  - name: XHTTP-Reality-Default
    type: vless
    server: node.example.net
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    network: xhttp
    reality-opts:
      public-key: TEST_PUBLIC_KEY
    xhttp-opts:
      path: /x
      download-settings:
        server: dl.example.net
        port: 443
        tls: true
        reality-opts:
          public-key: TEST_DL_KEY
  - name: XHTTP-Reality-ExplicitFalse
    type: vless
    server: node.example.net
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    network: xhttp
    reality-opts:
      public-key: TEST_PUBLIC_KEY
      ${OPTION}: false
    xhttp-opts:
      path: /x
      download-settings:
        server: dl.example.net
        port: 443
        tls: true
        reality-opts:
          public-key: TEST_DL_KEY
          ${OPTION}: false`;
        const builder = new ClashConfigBuilder(input, 'minimal', [], null, 'en-US', 'mihomo/1.0');
        const config = yaml.load(await builder.build());

        expect(config.proxies[0]['reality-opts'][OPTION]).toBe(true);
        expect(config.proxies[0]['xhttp-opts']['download-settings']['reality-opts'][OPTION]).toBe(true);
        expect(config.proxies[1]['reality-opts'][OPTION]).toBe(false);
        expect(config.proxies[1]['xhttp-opts']['download-settings']['reality-opts'][OPTION]).toBe(false);
    });

    it('does not inject support-x25519mlkem768 into empty reality-opts without public-key', async () => {
        const input = `proxies:
  - name: Empty-Reality
    type: vless
    server: node.example.net
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    reality-opts: {}`;
        const builder = new ClashConfigBuilder(input, 'minimal', [], null, 'en-US', 'mihomo/1.0');
        const config = yaml.load(await builder.build());

        expect(config.proxies[0]['reality-opts']).toEqual({});
    });

    it('preserves distinct native nodes and group references when only one explicitly sets support-x25519mlkem768: true', async () => {
        const input = `proxies:
  - name: Reality-A
    type: vless
    server: node.example.net
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    reality-opts:
      public-key: TEST_PUBLIC_KEY
      short-id: c94
  - name: Reality-B
    type: vless
    server: node.example.net
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    reality-opts:
      public-key: TEST_PUBLIC_KEY
      short-id: c94
      ${OPTION}: true
proxy-groups:
  - name: Custom-Test
    type: url-test
    url: https://www.gstatic.com/generate_204
    interval: 300
    proxies:
      - Reality-B`;
        const builder = new ClashConfigBuilder(input, 'minimal', [], null, 'en-US', 'mihomo/1.0');
        const config = yaml.load(await builder.build());

        expect(config.proxies.map(p => p.name)).toEqual(['Reality-A', 'Reality-B']);
        expect(config.proxies[0]['reality-opts'][OPTION]).toBe(true);
        expect(config.proxies[1]['reality-opts'][OPTION]).toBe(true);
        const customGroup = config['proxy-groups'].find(g => g.name === 'Custom-Test');
        expect(customGroup?.proxies).toEqual(['Reality-B']);
    });

    it('applies default support-x25519mlkem768 to inline proxy-providers in YAML input', async () => {
        const input = `proxy-providers:
  inline-provider:
    type: inline
    payload:
      - name: Inline-Default
        type: vless
        server: node.example.net
        port: 443
        uuid: 00000000-0000-4000-8000-000000000001
        tls: true
        reality-opts:
          public-key: TEST_PUBLIC_KEY
      - name: Inline-False
        type: vless
        server: node.example.net
        port: 443
        uuid: 00000000-0000-4000-8000-000000000001
        tls: true
        reality-opts:
          public-key: TEST_PUBLIC_KEY
          ${OPTION}: false`;
        const builder = new ClashConfigBuilder(input, 'minimal', [], null, 'en-US', 'mihomo/1.0');
        const config = yaml.load(await builder.build());
        const payload = config['proxy-providers']['inline-provider'].payload;

        expect(payload[0]['reality-opts'][OPTION]).toBe(true);
        expect(payload[1]['reality-opts'][OPTION]).toBe(false);
    });

    it('applies default support-x25519mlkem768 to inline proxy-providers from baseConfig without mutating baseConfig', async () => {
        const baseConfig = JSON.parse(JSON.stringify(CLASH_CONFIG));
        baseConfig['proxy-providers'] = {
            'base-inline': {
                type: 'inline',
                payload: [
                    {
                        name: 'Base-Inline-Default',
                        type: 'vless',
                        server: 'node.example.net',
                        port: 443,
                        uuid: '00000000-0000-4000-8000-000000000001',
                        tls: true,
                        network: 'xhttp',
                        'reality-opts': {
                            'public-key': 'TEST_PUBLIC_KEY'
                        },
                        'xhttp-opts': {
                            path: '/x',
                            'download-settings': {
                                server: 'dl.example.net',
                                port: 443,
                                tls: true,
                                'reality-opts': {
                                    'public-key': 'TEST_DL_KEY'
                                }
                            }
                        }
                    },
                    {
                        name: 'Base-Inline-False',
                        type: 'vless',
                        server: 'node.example.net',
                        port: 443,
                        uuid: '00000000-0000-4000-8000-000000000001',
                        tls: true,
                        'reality-opts': {
                            'public-key': 'TEST_PUBLIC_KEY',
                            [OPTION]: false
                        }
                    }
                ]
            }
        };
        const originalBaseConfig = structuredClone(baseConfig);
        const builder = new ClashConfigBuilder(realityUri(), 'minimal', [], baseConfig, 'en-US', 'mihomo/1.0');
        const config = yaml.load(await builder.build());
        const payload = config['proxy-providers']['base-inline'].payload;

        expect(payload[0]['reality-opts'][OPTION]).toBe(true);
        expect(payload[0]['xhttp-opts']['download-settings']['reality-opts'][OPTION]).toBe(true);
        expect(payload[1]['reality-opts'][OPTION]).toBe(false);
        expect(baseConfig).toEqual(originalBaseConfig);
        expect(baseConfig['proxy-providers']['base-inline'].payload[0]['reality-opts']).not.toHaveProperty(OPTION);
    });

    it.each(CASES)('keeps sing-box output unchanged for %s', async (value) => {
        const builder = new SingboxConfigBuilder(realityUri(value), 'minimal', [], null, 'en-US', 'sing-box/1.12');
        const config = await builder.build();
        const outbound = config.outbounds.find(item => item.type === 'vless');
        const legacyProxy = await ProxyParser.parse(realityUri());

        expect(outbound).toEqual(legacyProxy);
        expect(outbound.tls.reality).not.toHaveProperty('support_x25519mlkem768');
        expect(outbound.tls.reality).not.toHaveProperty(OPTION);
    });

    it('does not mutate the parsed Reality options when building sing-box output', async () => {
        const parsed = await ProxyParser.parse(realityUri('true'));
        const builder = new SingboxConfigBuilder('', 'minimal', [], null, 'en-US');

        builder.convertProxy(parsed);

        expect(parsed.tls.reality.support_x25519mlkem768).toBe(true);
    });

    it('ignores the Reality option for ordinary TLS links', async () => {
        const uri = realityUri('true').replace('security=reality', 'security=tls');
        const parsed = await ProxyParser.parse(uri);
        const builder = new ClashConfigBuilder(uri, 'minimal', [], null, 'en-US');
        const config = yaml.load(await builder.build());

        expect(parsed.tls).not.toHaveProperty('reality');
        expect(config.proxies[0]).not.toHaveProperty('reality-opts');
    });

    it.each([['true', true], ['false', false], [undefined, true]])(
        'uses the same Reality option mapping for Trojan (%s)', async (value, expected) => {
            const uri = realityUri(value).replace('vless://', 'trojan://');
            const builder = new ClashConfigBuilder(uri, 'minimal', [], null, 'en-US');
            const config = yaml.load(await builder.build());

            expect(config.proxies[0]['reality-opts']).toEqual({
                'public-key': 'TEST_PUBLIC_KEY',
                'short-id': 'c94',
                [OPTION]: expected
            });
        }
    );
});
