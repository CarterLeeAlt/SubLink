import { describe, it, expect } from 'vitest';
import { createApp } from '../src/app/createApp.jsx';
import { MemoryKVAdapter } from '../src/adapters/kv/memoryKv.js';
import { SURGE_SITE_RULE_SET_BASEURL, SURGE_IP_RULE_SET_BASEURL } from '../src/config/ruleUrls.js';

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

    it('defaults to balanced when no selectedRules are provided', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter');
        const text = await res.text();
        expect(text).toBe(await (await app.request('http://localhost/subconverter?selectedRules=balanced')).text());
    });

    it('uses the Clash target when target is omitted', async () => {
        const app = createTestApp();
        const params = new URLSearchParams({ selectedRules: '[]', customRules: JSON.stringify([
            { name: 'Skip', protocol: 'http', domain: 'guarded.example', domain_suffix: 'guarded.example',
                domain_keyword: 'guarded', src_ip_cidr: '10.0.0.1/32', ip_cidr: '10.0.0.2/32', site: 'guard-site', ip: 'guard-net' },
            { name: 'Keep', protocol: 'http', domain: 'also-guarded.example' },
            { name: 'Keep', domain: 'ordinary.example' },
            { name: 'Empty' }
        ]) });
        const defaultTarget = await app.request(`/subconverter?${params}`);
        expect(defaultTarget.status).toBe(200);
        const text = await defaultTarget.text();
        expect(text).not.toMatch(/Skip|Empty|guarded|guard-site|guard-net|10\.0\.0\.[12]/);
        expect(text).toContain('ruleset=Keep,[]DOMAIN,ordinary.example');
        expect(text).toContain('custom_proxy_group=Keep`');
        const response = await app.request(`/subconverter?${params}&target=clash`);
        expect(response.status).toBe(200);
        expect(await response.text()).toBe(text);
    });

    it('emits Surge-compatible inline rules with exactly one policy and preserves no-resolve', async () => {
        const params = new URLSearchParams({ target: 'surge', selectedRules: '[]', customRules: JSON.stringify([
            { name: 'Plain', src_ip_cidr: '10.0.0.1/32', site: 'plain-site', ip: 'plain-net', ip_cidr: '192.0.2.0/24,2001:db8::/32' },
            { name: 'Guarded', protocol: 'tls,HTTPS', src_ip_cidr: '10.0.0.2/32', site: 'guard-site', ip: 'guard-net',
                domain: 'guarded.example', domain_suffix: 'suffix.example', domain_keyword: 'word', ip_cidr: '192.0.2.1/32,2001:db8::1/128' },
            { name: 'One', protocol: 'QUIC' },
            { name: 'Either', protocol: 'http,quic' },
            { name: 'Skip', protocol: 'tcp,ssh', site: 'ignored', ip: 'ignored' },
            { name: 'App DNS', protocol: 'dns' },
            { name: 'Plain', protocol: 'ssh', domain: 'ignored.example' }
        ]) });
        const response = await createTestApp().request(`/subconverter?${params}`);
        expect(response.status).toBe(200);
        const text = await response.text();
        const site = SURGE_SITE_RULE_SET_BASEURL;
        const ip = SURGE_IP_RULE_SET_BASEURL;
        expect(text.split('\n').filter(line => /^ruleset=(Plain|Guarded|One|Either),/.test(line))).toEqual([
            'ruleset=Plain,[]SRC-IP,10.0.0.1/32',
            'ruleset=Guarded,[]AND,((SRC-IP,10.0.0.2/32),(PROTOCOL,HTTPS)),Guarded',
            `ruleset=Plain,[]RULE-SET,${site}plain-site.conf`,
            'ruleset=Guarded,[]AND,((DOMAIN,guarded.example),(PROTOCOL,HTTPS)),Guarded',
            'ruleset=Guarded,[]AND,((DOMAIN-SUFFIX,suffix.example),(PROTOCOL,HTTPS)),Guarded',
            'ruleset=Guarded,[]AND,((DOMAIN-KEYWORD,word),(PROTOCOL,HTTPS)),Guarded',
            `ruleset=Guarded,[]AND,((RULE-SET,${site}guard-site.conf),(PROTOCOL,HTTPS)),Guarded`,
            'ruleset=One,[]PROTOCOL,QUIC',
            'ruleset=Either,[]OR,((PROTOCOL,HTTP),(PROTOCOL,QUIC)),Either',
            'ruleset=Plain,[]IP-CIDR,192.0.2.0/24,no-resolve',
            'ruleset=Plain,[]IP-CIDR6,2001:db8::/32,no-resolve',
            `ruleset=Plain,[]RULE-SET,${ip}plain-net.txt,no-resolve`,
            'ruleset=Guarded,[]AND,((IP-CIDR,192.0.2.1/32,no-resolve),(PROTOCOL,HTTPS)),Guarded',
            'ruleset=Guarded,[]AND,((IP-CIDR6,2001:db8::1/128,no-resolve),(PROTOCOL,HTTPS)),Guarded',
            `ruleset=Guarded,[]AND,((RULE-SET,${ip}guard-net.txt,no-resolve),(PROTOCOL,HTTPS)),Guarded`
        ]);
        expect(text).toContain(`ruleset=DIRECT,[]RULE-SET,${site}private.conf`);
        expect(text).toContain(`ruleset=DIRECT,[]RULE-SET,${ip}private.txt,no-resolve`);
        expect(text).toContain('custom_proxy_group=One`');
        expect(text).not.toMatch(/Skip|ignored|App DNS|PROTOCOL,DNS|\[\](?:GEOIP|GEOSITE|SRC-IP-CIDR),/);
    });

    it.each(['', 'foo'])('rejects the explicitly supplied target %j', async target => {
        const response = await createTestApp().request(`/subconverter?target=${target}`);
        expect(response.status).toBe(400);
        expect(await response.text()).toContain('Invalid target: expected clash or surge');
    });

    it('accepts minimal preset', async () => {
        const app = createTestApp();
        const res = await app.request('http://localhost/subconverter?selectedRules=minimal');
        const text = await res.text();

        // Minimal includes Location:CN and Non-China, alongside the system rules.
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
        const lines = text.split(/\r?\n/);
        expect(lines).toContain('ruleset=🤖 其他 AI,[]GEOSITE,category-ai-!cn');
        expect(lines).toContain('ruleset=🔎 谷歌服务,[]GEOSITE,google');
        expect(lines).toContain('ruleset=Ⓜ️ Meta 服务,[]GEOSITE,meta');
        expect(lines).toContain('ruleset=🐦 X / Grok,[]GEOSITE,x');
        expect(lines).toContain('ruleset=💬 OpenAI,[]GEOSITE,openai');
        expect(lines).toContain('ruleset=🔆 Anthropic,[]GEOSITE,anthropic');
        expect(lines).toContain('ruleset=▶️ YouTube,[]GEOSITE,youtube');
        expect(lines).toContain('ruleset=🎞️ 流媒体,[]GEOSITE,netflix');
        expect(lines).toContain('ruleset=🎮 游戏平台,[]GEOSITE,steam');
        expect(lines).toContain('ruleset=✈️ Telegram,[]GEOSITE,telegram');
        expect(lines).toContain('ruleset=✈️ Telegram,[]GEOIP,telegram,no-resolve');
        expect(lines.some(line => line.endsWith(',[]GEOSITE,bilibili'))).toBe(false);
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
        const lines = text.split(/\r?\n/);
        expect(lines.some(line => line.endsWith(',[]GEOSITE,youtube'))).toBe(false);
        expect(lines.some(line => line.endsWith(',[]GEOSITE,meta'))).toBe(false);
        expect(lines.some(line => line.endsWith(',[]GEOSITE,x'))).toBe(false);
    });

    it('accepts customRules and emits SRC-IP-CIDR rules', async () => {
        const app = createTestApp();
        const customRules = JSON.stringify([
            { name: 'LAN', src_ip_cidr: '192.168.1.13,2001:db8::1,192.168.2.0/24' }
        ]);
        const res = await app.request(`http://localhost/subconverter?selectedRules=minimal&customRules=${encodeURIComponent(customRules)}`);
        const text = await res.text();

        expect(text.split('\n').filter(line => line.startsWith('ruleset=LAN,[]SRC-IP-CIDR,'))).toEqual([
            'ruleset=LAN,[]SRC-IP-CIDR,192.168.1.13/32', 'ruleset=LAN,[]SRC-IP-CIDR,2001:db8::1/128',
            'ruleset=LAN,[]SRC-IP-CIDR,192.168.2.0/24'
        ]);
    });

    it.each([
        [{ selectedRules: '["Google","Gooogle"]' }, 'Gooogle'],
        [{ customRules: '[{"name":"LAN","ip_cidr":"192.168.1.13"}]' }, 'rule 1 has invalid ip_cidr'],
        [{ customRules: '[{"name":"LAN","src_ip_cidr":"2001:db8::1/129"}]' }, 'rule 1 has invalid src_ip_cidr']
    ])('rejects invalid rules at the endpoint (%j)', async (query, message) => {
        const response = await createTestApp().request(`/subconverter?${new URLSearchParams(query)}`);
        expect(response.status).toBe(400);
        expect(await response.text()).toContain(message);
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

    it('routes private traffic directly and defaults the Location:CN group to DIRECT', async () => {
        const app = createTestApp();
        const rules = JSON.stringify(['Private', 'Location:CN', 'Google']);
        const res = await app.request(`http://localhost/subconverter?selectedRules=${encodeURIComponent(rules)}`);
        const text = await res.text();

        expect(text.split('\n')).toEqual(expect.arrayContaining([
            'ruleset=DIRECT,[]GEOSITE,private', 'ruleset=DIRECT,[]GEOIP,private,no-resolve',
            'custom_proxy_group=🏡 国内服务`select`[]DIRECT`[]🚀 节点选择'
        ]));
        expect(text).not.toMatch(/^custom_proxy_group=.*(?:私有网络|Private)/m);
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
            expect(text).toContain('JSON array of strings');
        });

    });
});
