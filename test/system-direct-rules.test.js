import { describe, expect, it } from 'vitest';
import yaml from 'js-yaml';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { SurgeConfigBuilder } from '../src/builders/SurgeConfigBuilder.js';
import {
    CLASH_CONFIG, SING_BOX_CONFIG, SING_BOX_CONFIG_V1_11, SURGE_CONFIG, SYSTEM_DIRECT_DOMAINS,
    SYSTEM_REJECT_DOMAINS,
    SURGE_SITE_RULE_SET_BASEURL, SURGE_IP_RULE_SET_BASEURL,
    generateRules, generateSubconverterConfig
} from '../src/config/index.js';
import { createTranslator } from '../src/i18n/index.js';

const input = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#Test-Node';
const lang = 'en-US';
const t = createTranslator(lang);
const selectedRules = ['Microsoft', 'Apple', 'Non-China'];
const customRules = Object.freeze([
    { name: 'ProbeOverride', src_ip_cidr: '192.168.1.10/32', domain_suffix: 'apple.com' },
    { name: ' ClockOverride ', domain: ' time.windows.com, ', domain_suffix: ['clock.example'], protocol: 'tls' },
    { name: 'MicrosoftOverride', site: 'microsoft' }
]);
const exactDomains = ['captive.apple.com', 'time.apple.com', 'time-ios.apple.com', 'time.windows.com'];
const suffixDomains = ['msftconnecttest.com', 'msftncsi.com'];
const domesticDoH = ['https://223.5.5.5/dns-query#DIRECT', 'https://223.6.6.6/dns-query#DIRECT'];
const domainLines = [
    ...exactDomains.map(host => `DOMAIN,${host}`),
    ...suffixDomains.map(host => `DOMAIN-SUFFIX,${host}`)
];

describe('system direct rules', () => {
    it('gives each Mihomo domestic DNS setting its own resolver list with an explicit direct dialer', () => {
        const dns = CLASH_CONFIG.dns;
        const policy = dns['nameserver-policy'];
        const probePolicy = policy[[...exactDomains, ...suffixDomains.map(host => `+.${host}`), 'time.*.apple.com'].join(',')];
        const lists = [dns['proxy-server-nameserver'], probePolicy, policy['geosite:cn'], dns['direct-nameserver']];

        expect(new Set(lists).size).toBe(lists.length);
        lists.forEach(list => expect(list).toEqual(domesticDoH));
    });

    it('keeps the domain list, custom order and normalized exact matches at the rule source', () => {
        expect(SYSTEM_DIRECT_DOMAINS).toEqual({ domain: exactDomains, domain_suffix: suffixDomains });
        expect(SYSTEM_REJECT_DOMAINS).toEqual({ domain: ['version.dessci.com'], domain_suffix: [] });
        const rules = generateRules(selectedRules, customRules);
        expect(rules.map(rule => rule.outbound)).toEqual([
            'ProbeOverride', 'ClockOverride', 'MicrosoftOverride', 'REJECT', 'DIRECT', ...selectedRules
        ]);
        expect(rules[1].domain).toEqual(['time.windows.com']);
        expect(rules[3]).toEqual({ site_rules: [], ip_rules: [], outbound: 'REJECT', ...SYSTEM_REJECT_DOMAINS });
        expect(rules[4]).toEqual({ site_rules: ['private'], ip_rules: ['private'], outbound: 'DIRECT', ...SYSTEM_DIRECT_DOMAINS });
        expect(generateRules([...selectedRules, 'Private'], customRules)).toEqual(rules);
    });

    it('emits Mihomo direct routes, private providers and domestic DNS exceptions', async () => {
        const config = yaml.load(await new ClashConfigBuilder(input, selectedRules, customRules, null, lang).build());
        const expectedPrefix = [
            'SRC-IP-CIDR,192.168.1.10/32,ProbeOverride',
            'DOMAIN-SUFFIX,apple.com,ProbeOverride',
            'RULE-SET,microsoft,MicrosoftOverride',
            'DOMAIN,version.dessci.com,REJECT',
            ...domainLines.map(line => `${line},DIRECT`),
            'RULE-SET,private,DIRECT'
        ];
        expect(config.rules.slice(0, expectedPrefix.length)).toEqual(expectedPrefix);
        expect(config.rules).toContain('RULE-SET,private-ip,DIRECT,no-resolve');
        expect(config['rule-providers'].private).toMatchObject({ behavior: 'domain', format: 'mrs' });
        expect(config['rule-providers']['private-ip'].behavior).toBe('ipcidr');
        expect(config['proxy-groups'].map(group => group.name)).toEqual([
            t('outboundNames.Node Select'), ...selectedRules.map(name => t(`outboundNames.${name}`)),
            'ProbeOverride', 'MicrosoftOverride', t('outboundNames.Fall Back')
        ]);

        const patterns = [...exactDomains, ...suffixDomains.map(host => `+.${host}`)];
        const filter = config.dns['fake-ip-filter'];
        expect(filter).toEqual(expect.arrayContaining([
            ...patterns, 'localhost', 'localhost.*', '+.lan', '+.local', '+.home.arpa', '+.in-addr.arpa', '+.ip6.arpa',
            'time.*.apple.com', 'time1.cloud.tencent.com', 'ntp.aliyun.com'
        ]));
        expect(new Set(filter).size).toBe(filter.length);
        const foreignDns = ['tcp://1.1.1.1', 'tcp://8.8.8.8', 'https://9.9.9.9/dns-query'];
        expect(config.dns.ipv6).toBe(false);
        expect(config.dns.nameserver).toEqual(foreignDns);
        const policy = Object.entries(config.dns['nameserver-policy']);
        expect(policy).toEqual([
            [[...patterns, 'time.*.apple.com'].join(','), domesticDoH],
            ['geosite:private', ['system']],
            ['geosite:cn', domesticDoH],
            ['geosite:geolocation-!cn', foreignDns]
        ]);
    });

    it.each([
        ['1.11', SING_BOX_CONFIG_V1_11], ['1.12', SING_BOX_CONFIG], ['1.14', SING_BOX_CONFIG]
    ])('emits distinct route and DNS matches for sing-box %s', async (version, baseConfig) => {
        const config = await new SingboxConfigBuilder(
            input, selectedRules, customRules, baseConfig, lang, null, false, false, null, null, version
        ).build();
        const expectedRoutes = [
            { source_ip_cidr: ['192.168.1.10/32'], outbound: 'ProbeOverride' },
            { domain_suffix: ['apple.com'], outbound: 'ProbeOverride' },
            { domain: ['time.windows.com'], outbound: 'ClockOverride', protocol: ['tls'] },
            { domain_suffix: ['clock.example'], outbound: 'ClockOverride', protocol: ['tls'] },
            { rule_set: ['microsoft'], outbound: 'MicrosoftOverride' },
            { domain: ['version.dessci.com'], action: 'reject' },
            { domain: exactDomains, outbound: 'DIRECT' },
            { domain_suffix: suffixDomains, outbound: 'DIRECT' },
            { rule_set: ['private'], action: 'resolve', server: 'dns_local' },
            { rule_set: ['private'], outbound: 'DIRECT' },
            { rule_set: ['microsoft'], outbound: t('outboundNames.Microsoft') },
            { rule_set: ['apple'], outbound: t('outboundNames.Apple') },
            { rule_set: ['geolocation-!cn'], outbound: t('outboundNames.Non-China') },
            { ip_is_private: true, outbound: 'DIRECT' }
        ];
        expect(config.route.rules.slice(4)).toEqual(expectedRoutes);
        expect(config.dns.reverse_mapping).toBeUndefined();
        expect(config.dns.independent_cache).toBe(true);
        const fakeIpIndex = config.dns.rules.findIndex(rule => rule.server === 'dns_fakeip');
        expect(fakeIpIndex).toBeGreaterThan(2);
        expect(config.dns.rules.slice(fakeIpIndex - 5, fakeIpIndex - 1)).toEqual([
            { rule_set: ['private'], server: 'dns_local' },
            { rule_set: ['geolocation-cn', 'cn'], server: 'dns_direct' },
            { domain: ['captive.apple.com'], server: 'dns_direct' },
            { domain_suffix: suffixDomains, server: 'dns_direct' }
        ]);
        expect(config.route.rule_set.map(rule => rule.tag)).toContain('private');
        expect(config.route.rule_set.map(rule => rule.tag)).not.toContain('private-ip');
        expect(config.outbounds.filter(outbound => outbound.tag === 'DIRECT')).toEqual([
            expect.objectContaining({ type: 'direct' })
        ]);
        expect(config.outbounds.map(outbound => outbound.tag)).not.toContain('Private');
        expect(config.outbounds.map(outbound => outbound.tag)).toContain('ClockOverride');
    });

    it('omits sing-box private resolve action without dns_local and follows renamed private rule sets', async () => {
        const noLocalBase = structuredClone(SING_BOX_CONFIG);
        noLocalBase.dns.servers = noLocalBase.dns.servers.filter(server => server.tag !== 'dns_local');
        noLocalBase.dns.rules = noLocalBase.dns.rules.filter(rule => rule.server !== 'dns_local');
        const withoutLocal = await new SingboxConfigBuilder(input, [], [], noLocalBase, lang, null, false, undefined, null, null, '1.14').build();
        expect(withoutLocal.route.rules.some(rule => rule.action === 'resolve')).toBe(false);
        expect(withoutLocal.route.rules).toContainEqual({ rule_set: ['private'], outbound: 'DIRECT' });

        const renamedInput = JSON.stringify({
            route: { rule_set: [{ type: 'inline', tag: 'private', rules: [{ domain: ['custom.private'] }] }] },
            outbounds: [{ type: 'shadowsocks', tag: 'Node', server: 'example.com', server_port: 443, method: 'aes-128-gcm', password: 'pw' }]
        });
        const renamed = await new SingboxConfigBuilder(renamedInput, [], [], SING_BOX_CONFIG, lang, null, false, undefined, null, null, '1.14').build();
        const resolveIdx = renamed.route.rules.findIndex(rule => rule.action === 'resolve' && rule.server === 'dns_local');
        expect(resolveIdx).toBeGreaterThan(-1);
        expect(renamed.route.rules[resolveIdx]).toEqual({ rule_set: ['sublink-private'], action: 'resolve', server: 'dns_local' });
        expect(renamed.route.rules[resolveIdx + 1]).toEqual({ rule_set: ['sublink-private'], outbound: 'DIRECT' });
    });

    it('emits Surge direct rules and keeps NTP outside the real IP exceptions', async () => {
        const config = await new SurgeConfigBuilder(input, selectedRules, customRules, null, lang).build();
        const [preRules, rules] = config.split('\n[Rule]\n');
        const expectedPrefix = [
            'SRC-IP,192.168.1.10/32,ProbeOverride',
            'DOMAIN-SUFFIX,apple.com,ProbeOverride',
            'AND,((DOMAIN,time.windows.com),(PROTOCOL,HTTPS)),ClockOverride',
            'AND,((DOMAIN-SUFFIX,clock.example),(PROTOCOL,HTTPS)),ClockOverride',
            `RULE-SET,${SURGE_SITE_RULE_SET_BASEURL}microsoft.conf,MicrosoftOverride`,
            'DOMAIN,version.dessci.com,REJECT',
            ...domainLines.map(line => `${line},DIRECT`),
            `RULE-SET,${SURGE_SITE_RULE_SET_BASEURL}private.conf,DIRECT`
        ];
        expect(rules.split('\n').slice(0, expectedPrefix.length)).toEqual(expectedPrefix);
        expect(preRules).toMatch(/^ipv6 = false$/m);
        expect(preRules.split('\n[Host]\n')[1].split('\n\n[Proxy]\n')[0].split('\n')).toEqual([
            '*.home.arpa = server:system', '*.lan = server:system', '*.local = server:system'
        ]);
        expect(rules).toContain(`RULE-SET,${SURGE_IP_RULE_SET_BASEURL}private.txt,DIRECT,no-resolve`);
        const groups = preRules.split('\n[Proxy Group]\n')[1];
        expect(groups).not.toMatch(/^(?:DIRECT|Private)\s*=/m);
        expect(groups).toMatch(/^ClockOverride\s*=/m);
        const realIp = preRules.match(/^always-real-ip = (.*)$/m)[1].split(', ');
        expect(realIp).toEqual(expect.arrayContaining([
            'captive.apple.com', ...suffixDomains.flatMap(host => [host, `*.${host}`]),
            '*.srv.nintendo.net', '*.stun.playstation.net', 'xbox.*.microsoft.com', '*.xboxlive.com',
            '*.logon.battlenet.com.cn', '*.logon.battle.net', 'stun.l.google.com', 'easy-login.10099.com.cn',
            '*-update.xoyocdn.com', '*.prod.cloud.netflix.com', 'appboot.netflix.com', '*-appboot.netflix.com'
        ]));
        expect(realIp.filter(host => ['time.apple.com', 'time-ios.apple.com', 'time.windows.com'].includes(host))).toEqual([]);
        expect(new Set(realIp).size).toBe(realIp.length);
    });

    it('omits the Surge Host section when a base config has no host entries', async () => {
        const config = await new SurgeConfigBuilder(input, [], [], { ...SURGE_CONFIG, host: [] }, lang).build();
        expect(config).not.toContain('\n[Host]\n');
    });

    it('emits Subconverter rules with built-in outbound names and no corresponding groups', () => {
        const config = generateSubconverterConfig({
            selectedRules, lang,
            customRules: [...customRules, { name: 'REJECT', domain: ['deny.example'] }]
        });
        const expectedPrefix = [
            'ruleset=ProbeOverride,[]SRC-IP-CIDR,192.168.1.10/32',
            'ruleset=ProbeOverride,[]DOMAIN-SUFFIX,apple.com',
            'ruleset=MicrosoftOverride,[]GEOSITE,microsoft',
            'ruleset=REJECT,[]DOMAIN,deny.example',
            'ruleset=REJECT,[]DOMAIN,version.dessci.com',
            ...domainLines.map(line => `ruleset=DIRECT,[]${line}`),
            'ruleset=DIRECT,[]GEOSITE,private'
        ];
        expect(config.split('\n').slice(1, expectedPrefix.length + 1)).toEqual(expectedPrefix);
        expect(config).toContain('ruleset=DIRECT,[]GEOIP,private,no-resolve');
        expect(config).not.toMatch(/^custom_proxy_group=(DIRECT|REJECT|Private|ClockOverride)`/m);
    });
});

describe('custom protocol rules across clients', () => {
    const guardedRules = [
        { name: 'Guarded', protocol: 'http,quic', src_ip_cidr: '10.0.0.1/32', domain: 'guarded.example',
            domain_suffix: 'suffix.example', domain_keyword: 'guarded-word', site: 'guard-site',
            ip_cidr: ['192.0.2.1/32', '2001:db8::/32'], ip: 'guard-net' },
        { name: 'Single', protocol: 'QUIC' },
        { name: 'Multiple', protocol: 'MTProto,DOH,DOH3,DOQ,DOT,TCP,UDP,STUN,HTTP,HTTPS,tls' },
        { name: 'App DNS', protocol: 'dns' },
        { name: 'Skip', protocol: 'http,ssh', domain: 'ssh.example', src_ip_cidr: '10.0.0.2/32', site: 'ssh-site', ip: 'ssh-net' },
        { name: 'Keep', protocol: 'ssh', domain: 'forbidden.example' },
        { name: 'Keep', domain: 'plain.example', site: 'shared-site', ip: 'shared-net' },
        { name: 'Other', protocol: 'http', site: 'shared-site', ip: 'shared-net' },
        { name: 'Empty' }
    ];

    it('keeps only referenced Mihomo policies and providers when skipping protocol rules', async () => {
        const config = yaml.load(await new ClashConfigBuilder(input, [], guardedRules, null, lang).build());
        expect(config.rules.slice(0, 2)).toEqual(['DOMAIN,plain.example,Keep', 'RULE-SET,shared-site,Keep']);
        expect(config.rules).toContain('RULE-SET,shared-net-ip,Keep,no-resolve');
        expect(config.rules.join('\n')).not.toMatch(/Guarded|Single|Multiple|Skip|Other|Empty|forbidden|10\.0\.0\.[12]/);
        expect(Object.keys(config['rule-providers'])).toEqual(['private', 'shared-site', 'private-ip', 'shared-net-ip']);
        expect(config['proxy-groups'].map(group => group.name)).toEqual([
            t('outboundNames.Node Select'), 'Keep', t('outboundNames.Fall Back')
        ]);
    });

    it('keeps every Surge matcher scoped to its protocol and comments once per skipped rule', async () => {
        const config = await new SurgeConfigBuilder(input, [], guardedRules, null, lang).build();
        const [groups, rulesText] = config.split('\n[Rule]\n');
        const rules = rulesText.split('\n');
        const protocol = 'OR,((PROTOCOL,HTTP),(PROTOCOL,QUIC))';
        expect(rules.filter(rule => rule.endsWith(',Guarded'))).toEqual([
            'SRC-IP,10.0.0.1/32', 'DOMAIN,guarded.example', 'DOMAIN-SUFFIX,suffix.example', 'DOMAIN-KEYWORD,guarded-word',
            `RULE-SET,${SURGE_SITE_RULE_SET_BASEURL}guard-site.conf`,
            'IP-CIDR,192.0.2.1/32,no-resolve', 'IP-CIDR6,2001:db8::/32,no-resolve',
            `RULE-SET,${SURGE_IP_RULE_SET_BASEURL}guard-net.txt,no-resolve`
        ].map(matcher => `AND,((${matcher}),(${protocol})),Guarded`));
        expect(rules).toContain('PROTOCOL,QUIC,Single');
        expect(rules).toContain('OR,((PROTOCOL,MTProto),(PROTOCOL,DOH),(PROTOCOL,DOH3),(PROTOCOL,DOQ),(PROTOCOL,DOT),(PROTOCOL,TCP),(PROTOCOL,UDP),(PROTOCOL,STUN),(PROTOCOL,HTTP),(PROTOCOL,HTTPS)),Multiple');
        expect(rules.filter(rule => rule.startsWith('#'))).toEqual([
            '# Unsupported protocol for Surge, skipped: dns (App DNS)',
            '# Unsupported protocol for Surge, skipped: ssh (Skip)', '# Unsupported protocol for Surge, skipped: ssh (Keep)'
        ]);
        expect(rulesText).not.toContain('PROTOCOL,DNS');
        expect(rulesText).not.toMatch(/ssh\.example|ssh-site|ssh-net|forbidden\.example|10\.0\.0\.2/);
        expect(rules).toContain('DOMAIN,plain.example,Keep');
        expect(groups).toMatch(/^Keep = /m);
        expect(groups).not.toMatch(/^(Skip|Empty|App DNS) = /m);
    });
});
