import { describe, it, expect } from 'vitest';
import { createApp } from '../src/app/createApp.jsx';
import { MemoryKVAdapter } from '../src/adapters/kv/memoryKv.js';
import { PREDEFINED_RULE_SETS } from '../src/config/index.js';

const createTestApp = (overrides = {}) => {
    const runtime = {
        kv: overrides.kv ?? new MemoryKVAdapter(),
        assetFetcher: overrides.assetFetcher ?? null,
        logger: console,
        config: {
            configTtlSeconds: 60,
            shortLinkTtlSeconds: null,
            ...(overrides.config || {})
        }
    };
    return createApp(runtime);
};

describe('GET /subconverter', () => {
    it('returns text/plain with INI format', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter');
        expect(res.status).toBe(200);
        expect(res.headers.get('content-type')).toContain('text/plain');
        const text = await res.text();
        expect(text).toContain('[custom]');
        expect(text).toContain('enable_rule_generator=true');
        expect(text).toContain('overwrite_original_rules=true');
    });

    it('defaults to balanced preset when no selectedRules provided', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter');
        const text = await res.text();

        // balanced preset includes Google, Youtube, AI Services, Telegram, etc.
        PREDEFINED_RULE_SETS.balanced.forEach(ruleName => {
            // Each selected rule should produce at least one ruleset line
            // (either GEOSITE or GEOIP)
            expect(text).toMatch(/ruleset=/);
        });

        // Check for specific rules from balanced set
        expect(text).toContain('GEOSITE,google');
        expect(text).toContain('GEOSITE,youtube');
        expect(text).toContain('GEOIP,telegram');
    });

    it('accepts minimal preset', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter?selectedRules=minimal');
        const text = await res.text();

        // minimal: Location:CN, Private, Non-China
        expect(text).toContain('GEOSITE,geolocation-cn');
        expect(text).toContain('GEOIP,private');
        expect(text).toContain('GEOSITE,geolocation-!cn');

        // Should NOT contain rules outside minimal
        expect(text).not.toContain('GEOSITE,google');
        expect(text).not.toContain('GEOSITE,youtube');
    });

    it('accepts comprehensive preset', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter?selectedRules=comprehensive');
        const text = await res.text();

        // comprehensive includes all rules
        expect(text).toContain('GEOSITE,category-ai-!cn');
        expect(text).toContain('GEOSITE,google');
        expect(text).toContain('GEOSITE,bilibili');
        expect(text).toContain('GEOSITE,youtube');
        expect(text).toContain('GEOSITE,netflix');
        expect(text).toContain('GEOSITE,steam');
        expect(text).toContain('GEOIP,telegram');
    });

    it('accepts JSON array for selectedRules', async () => {
        const app = createTestApp();
        const rules = JSON.stringify(['Google', 'Telegram']);
        const res = await app.request(`http://localhost/subconverter?selectedRules=${encodeURIComponent(rules)}`);
        const text = await res.text();

        expect(text).toContain('GEOSITE,google');
        expect(text).toContain('GEOIP,google');
        expect(text).toContain('GEOIP,telegram');

        // Should NOT contain rules not selected
        expect(text).not.toContain('GEOSITE,youtube');
        expect(text).not.toContain('GEOSITE,bilibili');
    });

    it('accepts customRules and emits SRC-IP-CIDR rules', async () => {
        const app = createTestApp();
        const customRules = JSON.stringify([
            { name: 'LAN', src_ip_cidr: '192.168.1.13/32' }
        ]);
        const res = await app.request(`http://localhost/subconverter?selectedRules=minimal&customRules=${encodeURIComponent(customRules)}`);
        const text = await res.text();

        expect(text).toContain('ruleset=LAN,[]SRC-IP-CIDR,192.168.1.13/32');
    });

    it('generates proxy groups without Auto Select by default', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter?selectedRules=minimal');
        const text = await res.text();

        const nodeSelect = text.split('\n').find(line => line.startsWith('custom_proxy_group=🚀 节点选择`'));
        expect(nodeSelect).toBe('custom_proxy_group=🚀 节点选择`select`.*`[]DIRECT');
        expect(text).not.toContain('自动选择');

        // Fall Back group
        expect(text).toMatch(/custom_proxy_group=.*漏网之鱼.*select/);

        // FINAL rule
        expect(text).toContain('[]FINAL');
    });

    it('emits a custom REJECT rule without creating a proxy group', async () => {
        const app = createTestApp();
        const rules = JSON.stringify([{ name: 'REJECT', site: ['category-ads-all'] }]);
        const res = await app.request(`http://localhost/subconverter?customRules=${encodeURIComponent(rules)}`);
        expect(res.status).toBe(200);
        const text = await res.text();

        expect(text).toContain('ruleset=REJECT,[]GEOSITE,category-ads-all');
        expect(text).not.toMatch(/^custom_proxy_group=REJECT`/m);
    });

    it('maps Private and Location:CN to DIRECT', async () => {
        const app = createTestApp();
        const rules = JSON.stringify(['Private', 'Location:CN', 'Google']);
        const res = await app.request(`http://localhost/subconverter?selectedRules=${encodeURIComponent(rules)}`);
        const text = await res.text();

        // Private group should have DIRECT as first option
        expect(text).toMatch(/custom_proxy_group=.*私有网络.*select.*\[]DIRECT/);
        // Location:CN group should have DIRECT as first option
        expect(text).toMatch(/custom_proxy_group=.*国内服务.*select.*\[]DIRECT/);
    });

    it('maps other rules to Node Select', async () => {
        const app = createTestApp();
        const rules = JSON.stringify(['Google']);
        const res = await app.request(`http://localhost/subconverter?selectedRules=${encodeURIComponent(rules)}`);
        const text = await res.text();

        // Google group should reference Node Select
        expect(text).toMatch(/custom_proxy_group=.*谷歌服务.*select.*\[].*节点选择/);
    });

    it('respects include_auto_select=false', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter?selectedRules=minimal&include_auto_select=false');
        const text = await res.text();

        // Should NOT have Auto Select group
        expect(text).not.toMatch(/custom_proxy_group=.*自动选择.*url-test/);

        // Node Select should not reference Auto Select
        const nodeSelectLine = text.split('\n').find(l => l.includes('节点选择') && l.includes('custom_proxy_group'));
        expect(nodeSelectLine).toBeDefined();
        expect(nodeSelectLine).not.toContain('自动选择');
    });

    it('adds the Auto Select group and its Node Select reference when opted in', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter?selectedRules=minimal&include_auto_select=true');
        const text = await res.text();

        expect(res.status).toBe(200);
        expect(text).toMatch(/custom_proxy_group=⚡ 自动选择`url-test`/);
        expect(text).toMatch(/custom_proxy_group=🚀 节点选择`select`\[\]⚡ 自动选择/);
    });

    it('orders domain rules before IP rules', async () => {
        const app = createTestApp();
        const rules = JSON.stringify(['Google']);
        const res = await app.request(`http://localhost/subconverter?selectedRules=${encodeURIComponent(rules)}`);
        const text = await res.text();

        const geositeLine = text.indexOf('GEOSITE,google');
        const geoipLine = text.indexOf('GEOIP,google');

        expect(geositeLine).toBeGreaterThan(-1);
        expect(geoipLine).toBeGreaterThan(-1);
        expect(geositeLine).toBeLessThan(geoipLine);
    });

    it('supports lang parameter for i18n', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter?selectedRules=minimal&lang=en&include_auto_select=true');
        const text = await res.text();

        // English translations
        expect(text).toContain('Node Select');
        expect(text).toContain('Auto Select');
        expect(text).toContain('Fall Back');
    });

    describe('group_by_country=true', () => {
        it('generates country groups with regex patterns', async () => {
            const app = createTestApp();
            const res = await app.request('http://localhost/subconverter?selectedRules=minimal&group_by_country=true');
            const text = await res.text();

            const getPattern = (groupLabel) => {
                const line = text.split('\n').find(l => l.startsWith(`custom_proxy_group=${groupLabel}\`url-test\``));
                expect(line).toBeDefined();
                const rawPattern = line.split('`')[2];
                expect(rawPattern.startsWith('(?i)')).toBe(true);
                return new RegExp(rawPattern.slice(4), 'i');
            };

            const hk = getPattern('🇭🇰 Hong Kong');
            expect(hk.test('HK_01')).toBe(true);
            expect(hk.test('🇭🇰 01')).toBe(true);
            expect(hk.test('香港节点')).toBe(true);
            expect(hk.test('thinking')).toBe(false);

            const jp = getPattern('🇯🇵 Japan');
            expect(jp.test('Japan01')).toBe(true);
            expect(jp.test('日本线路')).toBe(true);

            const us = getPattern('🇺🇸 United States');
            expect(us.test('US_01')).toBe(true);
            expect(us.test('plus')).toBe(false);
        });

        it('generates Manual Switch group with all nodes', async () => {
            const app = createTestApp();
            const res = await app.request('http://localhost/subconverter?selectedRules=minimal&group_by_country=true');
            const text = await res.text();

            // Manual Switch group should select all nodes
            expect(text).toMatch(/custom_proxy_group=.*手动切换.*`select`\.\*/);
        });

        it('Node Select references country groups instead of .*', async () => {
            const app = createTestApp();
            const res = await app.request('http://localhost/subconverter?selectedRules=minimal&group_by_country=true');
            const text = await res.text();

            const nodeSelectLine = text.split('\n').find(l => l.includes('节点选择') && l.includes('`select`'));
            expect(nodeSelectLine).toBeDefined();

            // Should reference country groups
            expect(nodeSelectLine).toContain('[]🇭🇰 Hong Kong');
            expect(nodeSelectLine).toContain('[]🇯🇵 Japan');

            // Should NOT end with .*  (individual node matching)
            expect(nodeSelectLine).not.toMatch(/\.\*$/);
            expect(nodeSelectLine).not.toMatch(/`\.\*`/);
        });

        it('outbound groups reference country groups when groupByCountry', async () => {
            const app = createTestApp();
            const rules = JSON.stringify(['Google']);
            const res = await app.request(`http://localhost/subconverter?selectedRules=${encodeURIComponent(rules)}&group_by_country=true`);
            const text = await res.text();

            const googleLine = text.split('\n').find(l => l.includes('谷歌服务') && l.includes('`select`'));
            expect(googleLine).toBeDefined();
            expect(googleLine).toContain('[]🇭🇰 Hong Kong');
            expect(googleLine).toContain('[]🇺🇸 United States');
            expect(googleLine).not.toMatch(/`\.\*/);
        });

        it('works with groupByCountry and include_auto_select=false', async () => {
            const app = createTestApp();
            const res = await app.request('http://localhost/subconverter?selectedRules=minimal&group_by_country=true&include_auto_select=false');
            const text = await res.text();

            // Should NOT have Auto Select
            expect(text).not.toMatch(/custom_proxy_group=.*自动选择.*url-test/);

            // Node Select should reference Manual Switch and country groups but NOT Auto Select
            const nodeSelectLine = text.split('\n').find(l => l.includes('节点选择') && l.includes('`select`'));
            expect(nodeSelectLine).toBeDefined();
            expect(nodeSelectLine).toContain('手动切换');
            expect(nodeSelectLine).not.toContain('自动选择');
        });

        it('generates all 30 country groups', async () => {
            const app = createTestApp();
            const res = await app.request('http://localhost/subconverter?selectedRules=minimal&group_by_country=true');
            const text = await res.text();

            const countryGroupCount = (text.match(/custom_proxy_group=.+`url-test`\(\?i\)\(.+\)`http/g) || []).length;
            expect(countryGroupCount).toBe(30);
        });

        it('uses English group names with lang=en', async () => {
            const app = createTestApp();
            const res = await app.request('http://localhost/subconverter?selectedRules=minimal&group_by_country=true&lang=en');
            const text = await res.text();

            expect(text).toContain('Manual Switch');
            expect(text).toContain('Node Select');
            // Country groups should still appear
            expect(text).toContain('🇯🇵 Japan');
        });
    });

    describe('invalid selectedRules', () => {
        it('returns 400 for invalid preset name', async () => {
            const app = createTestApp();
            const res = await app.request('http://localhost/subconverter?selectedRules=balancde');
            expect(res.status).toBe(400);
            const text = await res.text();
            expect(text).toContain('Invalid selectedRules');
            expect(text).toContain('balancde');
        });

        it('returns 400 for non-JSON non-preset string', async () => {
            const app = createTestApp();
            const res = await app.request('http://localhost/subconverter?selectedRules=foobar');
            expect(res.status).toBe(400);
            const text = await res.text();
            expect(text).toContain('Invalid selectedRules');
        });

        it('returns 400 for JSON object (not array)', async () => {
            const app = createTestApp();
            const obj = JSON.stringify({ rule: 'Google' });
            const res = await app.request(`http://localhost/subconverter?selectedRules=${encodeURIComponent(obj)}`);
            expect(res.status).toBe(400);
            const text = await res.text();
            expect(text).toContain('must be a preset name');
        });

        it('defaults to balanced when selectedRules is not provided', async () => {
            const app = createTestApp();
            const res = await app.request('http://localhost/subconverter');
            expect(res.status).toBe(200);
            const text = await res.text();
            // balanced preset includes Google and Youtube
            expect(text).toContain('GEOSITE,google');
            expect(text).toContain('GEOSITE,youtube');
        });
    });
});
