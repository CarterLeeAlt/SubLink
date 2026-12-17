import { describe, it, expect } from 'vitest';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';

/**
 * Companion to the #297 follow-up: when a user toggled clash_mode=global, DNS
 * UDP packets matched the clash_mode rule before hijack-dns and were dispatched
 * to a selector, which then failed on UDP because every node had been emitted
 * with `network: "tcp"`. The selector failure is fixed elsewhere by dropping
 * the bad field; this test pins the route ordering so even a future global-mode
 * toggle keeps DNS on the hijack path.
 */
describe('sing-box route.rules: hijack-dns precedes clash_mode rules', () => {
    it('lets only explicit custom DNS rules run between sniff and hijack-dns in input order', async () => {
        const input = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#Test-Node';
        const customRules = [
            { name: 'DIRECT', protocol: ['DNS', 'http', 'dns'], domain: 'dns.example', ip: 'custom-net' },
            { name: 'REJECT', protocol: 'dns', src_ip_cidr: '192.0.2.1/32', site: 'custom-site' },
            { name: 'Tunnel', protocol: 'dns' },
            { name: 'HTTP', protocol: 'http', domain_suffix: 'web.example' },
            { name: 'SSH', protocol: 'ssh' }
        ];
        const config = await new SingboxConfigBuilder(input, [], customRules, null, 'en-US').build();
        const rules = config.route.rules;
        expect(rules.slice(0, 9)).toEqual([
            { action: 'sniff' },
            { domain: ['dns.example'], protocol: ['dns'], outbound: 'DIRECT' },
            { rule_set: ['custom-net-ip'], protocol: ['dns'], outbound: 'DIRECT' },
            { source_ip_cidr: ['192.0.2.1/32'], protocol: ['dns'], action: 'reject' },
            { rule_set: ['custom-site'], protocol: ['dns'], action: 'reject' },
            { protocol: ['dns'], outbound: 'Tunnel' },
            { protocol: 'dns', action: 'hijack-dns' },
            { clash_mode: 'direct', outbound: 'DIRECT' },
            expect.objectContaining({ clash_mode: 'global' })
        ]);
        expect(rules.slice(9).filter(rule => rule.protocol)).toEqual([
            { domain: ['dns.example'], protocol: ['http'], outbound: 'DIRECT' },
            { domain_suffix: ['web.example'], protocol: ['http'], outbound: 'HTTP' },
            { protocol: ['ssh'], outbound: 'SSH' },
            { rule_set: ['custom-net-ip'], protocol: ['http'], outbound: 'DIRECT' }
        ]);
    });

    const vlessUrl = 'vless://12345678-1234-1234-1234-123456789abc@example.com:443?security=tls&sni=example.com#TestVless';

    it('hijack-dns sits before any clash_mode rule', async () => {
        const builder = new SingboxConfigBuilder(vlessUrl, [], [], null, 'zh-CN', null, false);
        const result = await builder.build();
        const rules = result.route.rules;

        const dnsHijackIdx = rules.findIndex(r => r.action === 'hijack-dns' && r.protocol === 'dns');
        const firstClashModeIdx = rules.findIndex(r => r.clash_mode);

        expect(dnsHijackIdx).toBeGreaterThanOrEqual(0);
        expect(firstClashModeIdx).toBeGreaterThanOrEqual(0);
        expect(dnsHijackIdx).toBeLessThan(firstClashModeIdx);
    });

    it('sniff action is present and precedes hijack-dns', async () => {
        const builder = new SingboxConfigBuilder(vlessUrl, [], [], null, 'zh-CN', null, false);
        const result = await builder.build();
        const rules = result.route.rules;

        const sniffIdx = rules.findIndex(r => r.action === 'sniff' && !r.protocol);
        const dnsHijackIdx = rules.findIndex(r => r.action === 'hijack-dns');

        expect(sniffIdx).toBeGreaterThanOrEqual(0);
        expect(sniffIdx).toBeLessThan(dnsHijackIdx);
    });
});
