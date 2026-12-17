import { describe, it, expect } from 'vitest';
import { generateRules, normalizeCustomRules } from '../src/config/ruleGenerators.js';
import { InvalidPayloadError } from '../src/services/errors.js';
import { emitClashRules } from '../src/builders/helpers/clashConfigUtils.js';
import { createTranslator } from '../src/i18n/index.js';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { SurgeConfigBuilder } from '../src/builders/SurgeConfigBuilder.js';

describe('SRC-IP-CIDR / source_ip_cidr custom rule support', () => {
    it('generateRules should parse src_ip_cidr into string[]', () => {
        const rules = generateRules('minimal', [
            { name: 'LAN', src_ip_cidr: '192.168.11.13/32, 192.168.10.0/24' }
        ]);

        expect(rules[0].outbound).toBe('LAN');
        expect(rules[0].src_ip_cidr).toEqual(['192.168.11.13/32', '192.168.10.0/24']);
    });

    it('generateRules should treat empty src_ip_cidr as []', () => {
        const rules = generateRules('minimal', [
            { name: 'LAN', src_ip_cidr: ' , , ' }
        ]);

        expect(rules[0].outbound).toBe('LAN');
        expect(rules[0].src_ip_cidr).toEqual([]);
    });

    it('generateRules should accept src_ip_cidr as string[]', () => {
        const rules = generateRules('minimal', [
            { name: 'LAN', src_ip_cidr: [' 192.168.11.13/32 ', '', '192.168.10.0/24'] }
        ]);

        expect(rules[0].outbound).toBe('LAN');
        expect(rules[0].src_ip_cidr).toEqual(['192.168.11.13/32', '192.168.10.0/24']);
    });

    it('emitClashRules should emit SRC-IP-CIDR rules', () => {
        const t = createTranslator('zh-CN');
        const lines = emitClashRules([
            { outbound: 'LAN', src_ip_cidr: ['192.168.11.13', '2001:db8::1', '2001:db8::/64'] }
        ], t);

        expect(lines).toEqual([
            'SRC-IP-CIDR,192.168.11.13/32,LAN', 'SRC-IP-CIDR,2001:db8::1/128,LAN', 'SRC-IP-CIDR,2001:db8::/64,LAN'
        ]);
    });

    it('SingboxConfigBuilder should add source_ip_cidr rules', async () => {
        const input = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#HK-Node-1';
        const customRules = [{ name: 'LAN', src_ip_cidr: '192.168.11.13,2001:db8::1,192.168.10.0/24' }];

        const builder = new SingboxConfigBuilder(input, 'minimal', customRules, null, 'zh-CN', 'test-agent');
        await builder.build();

        const routeRules = builder.config?.route?.rules || [];
        const hit = routeRules.find(r => Array.isArray(r?.source_ip_cidr) && r.source_ip_cidr.includes('192.168.11.13/32'));
        expect(hit).toBeTruthy();
        expect(hit.source_ip_cidr).toEqual(['192.168.11.13/32', '2001:db8::1/128', '192.168.10.0/24']);
        expect(hit.outbound).toBe('LAN');
        expect(Object.prototype.hasOwnProperty.call(hit, 'protocol')).toBe(false);
    });

    it('SingboxConfigBuilder should include protocol when specified', async () => {
        const input = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#HK-Node-1';
        const customRules = [{ name: 'LAN', src_ip_cidr: '192.168.11.13/32', protocol: 'http' }];

        const builder = new SingboxConfigBuilder(input, 'minimal', customRules, null, 'zh-CN', 'test-agent');
        await builder.build();

        const routeRules = builder.config?.route?.rules || [];
        const hit = routeRules.find(r => Array.isArray(r?.source_ip_cidr) && r.source_ip_cidr.includes('192.168.11.13/32'));
        expect(hit).toBeTruthy();
        expect(hit.outbound).toBe('LAN');
        expect(hit.protocol).toEqual(['http']);
    });

    it('SurgeConfigBuilder preserves the source IP prefix length', async () => {
        const input = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#HK-Node-1';
        const customRules = [{ name: 'LAN', src_ip_cidr: '192.168.11.13/32' }];

        const builder = new SurgeConfigBuilder(input, 'minimal', customRules, null, 'zh-CN', 'test-agent');
        const text = await builder.build();

        expect(text).toContain('SRC-IP,192.168.11.13/32,LAN');
    });

    it('SurgeConfigBuilder emits IPv4 and IPv6 source ranges and addresses in order', async () => {
        const input = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#HK-Node-1';
        const addresses = ['192.168.10.0/24', '2001:db8::/64', '192.168.11.13', '2001:db8::1'];
        const customRules = [{ name: 'LAN', src_ip_cidr: addresses }];

        const builder = new SurgeConfigBuilder(input, 'minimal', customRules, null, 'zh-CN', 'test-agent');
        const text = await builder.build();

        expect(text.split('\n[Rule]\n')[1].split('\n').slice(0, addresses.length))
            .toEqual(addresses.map(address => `SRC-IP,${address},LAN`));
    });
});

describe('custom CIDR validation', () => {
    it.each([
        ['ip_cidr', '192.0.2.1'], ['ip_cidr', '2001:db8::1'], ['ip_cidr', '192.0.2.1/33'],
        ['ip_cidr', '2001:db8::/129'], ['ip_cidr', '192.0.2.1/'], ['ip_cidr', '192.0.2.1/-1'],
        ['ip_cidr', '192.0.2.1/1.5'], ['ip_cidr', '192.0.2.1/01'], ['ip_cidr', '192.0.2.1/0/1'],
        ['src_ip_cidr', '999.0.2.1/24'], ['src_ip_cidr', '192.000.2.1'], ['src_ip_cidr', '2001:::1'],
        ['src_ip_cidr', 'fe80::1%eth0/64'], ['src_ip_cidr', 'node.example'], ['src_ip_cidr', 123],
        ['ip_cidr', ['192.0.2.1/32', false]]
    ])('rejects an invalid %s value %j with the rule position', (field, value) => {
        const normalize = () => normalizeCustomRules([{ name: 'Good' }, { name: 'Bad', [field]: value }]);
        expect(normalize).toThrow(InvalidPayloadError);
        expect(normalize).toThrow(new RegExp(`rule 2.*${field}`));
    });

    it('accepts both prefix boundaries for IPv4 and IPv6', () => {
        const ip_cidr = ['0.0.0.0/0', '192.0.2.1/32', '::/0', '2001:db8::1/128'];
        expect(normalizeCustomRules([{ name: 'Bounds', ip_cidr, src_ip_cidr: ip_cidr }])[0])
            .toMatchObject({ ip_cidr, src_ip_cidr: ip_cidr });
    });
});
