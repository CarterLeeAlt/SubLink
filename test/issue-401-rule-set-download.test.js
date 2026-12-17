import { describe, it, expect } from 'vitest';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { SING_BOX_CONFIG } from '../src/config/index.js';
import { createApp } from '../src/app/createApp.jsx';
import { MemoryKVAdapter } from '../src/adapters/kv/memoryKv.js';

/**
 * Issues #401/#408: remote rule-sets must not rely on sing-box's implicit
 * default HTTP client (deprecated in 1.14, removed in 1.16) and downloads
 * should go DIRECT so fetching never depends on a proxy that is not up yet.
 * <1.14 keeps the legacy download_detour field (http_client is an unknown
 * field there and would fail config validation); >=1.14 gets an explicit
 * shared http_clients entry + route.default_http_client.
 */
describe('sing-box rule-set download detour', () => {
    const vlessUrl = 'vless://12345678-1234-1234-1234-123456789abc@example.com:443?security=tls&sni=example.com#TestVless';

    const buildWithVersion = async (singboxVersion, baseConfig = null) => {
        const builder = new SingboxConfigBuilder(
            vlessUrl, [], [], baseConfig, 'zh-CN', null, false,
            false, undefined, undefined, singboxVersion
        );
        return builder.build();
    };

    it('adds download_detour to every remote rule-set on the default 1.12 tier', async () => {
        const result = await buildWithVersion('1.12');
        const ruleSets = result.route.rule_set;
        expect(ruleSets.length).toBeGreaterThan(0);
        ruleSets.forEach(rs => {
            if (rs.type === 'remote') {
                expect(rs.download_detour).toBe('DIRECT');
                expect(rs).not.toHaveProperty('http_client');
            }
        });
        expect(result).not.toHaveProperty('http_clients');
        expect(result.route).not.toHaveProperty('default_http_client');
    });

    it('adds download_detour on the 1.11 tier', async () => {
        const result = await buildWithVersion('1.11');
        const ruleSets = result.route.rule_set;
        expect(ruleSets.length).toBeGreaterThan(0);
        ruleSets.forEach(rs => {
            if (rs.type === 'remote') {
                expect(rs.download_detour).toBe('DIRECT');
                expect(rs).not.toHaveProperty('http_client');
            }
        });
    });

    it('uses a shared http_client instead of download_detour on the 1.14 tier', async () => {
        const result = await buildWithVersion('1.14');
        result.route.rule_set.forEach(rs => {
            expect(rs).not.toHaveProperty('download_detour');
            expect(rs).not.toHaveProperty('http_client');
        });
        expect(result.http_clients).toEqual([{ tag: 'rule-set-download', detour: 'DIRECT' }]);
        expect(result.route.default_http_client).toBe('rule-set-download');
    });

    it('keeps the DIRECT detour target non-empty on the 1.14 tier', async () => {
        // sing-box >=1.12 rejects a detour to an empty direct outbound
        const result = await buildWithVersion('1.14');
        const direct = result.outbounds.find(o => o.tag === 'DIRECT');
        expect(direct.domain_resolver).toBe('dns_direct');
    });

    it('only sets a direct resolver on tiers that support it', async () => {
        const legacy = await buildWithVersion('1.11');
        const typed = await buildWithVersion('1.12');
        expect(legacy.outbounds.find(o => o.tag === 'DIRECT')).toEqual({ type: 'direct', tag: 'DIRECT' });
        expect(typed.outbounds.find(o => o.tag === 'DIRECT').domain_resolver).toBe('dns_direct');
    });

    it('falls back to the first direct dns server tag when no default resolver exists', async () => {
        const baseConfig = JSON.parse(JSON.stringify(SING_BOX_CONFIG));
        delete baseConfig.route.default_domain_resolver;
        delete baseConfig.outbounds.find(outbound => outbound.tag === 'DIRECT').domain_resolver;
        const result = await buildWithVersion('1.14', baseConfig);
        const direct = result.outbounds.find(o => o.tag === 'DIRECT');
        expect(direct.domain_resolver).toBe('dns_resolver');
    });

    it('respects an existing http_clients entry from the base config on the 1.14 tier', async () => {
        const baseConfig = {
            ...SING_BOX_CONFIG,
            http_clients: [{ tag: 'my-client', detour: 'DIRECT' }]
        };
        const result = await buildWithVersion('1.14', baseConfig);
        expect(result.http_clients).toEqual([{ tag: 'my-client', detour: 'DIRECT' }]);
        expect(result.route.default_http_client).toBe('my-client');
        const direct = result.outbounds.find(o => o.tag === 'DIRECT');
        expect(direct.domain_resolver).toBe('dns_direct');
    });
});

describe('sing-box version tier resolution', () => {
    const vmessUrl = 'vmess://ew0KICAidiI6ICIyIiwNCiAgInBzIjogInRlc3QiLA0KICAiYWRkIjogIjEuMS4xLjEiLA0KICAicG9ydCI6ICI0NDMiLA0KICAiaWQiOiAiYWRkNjY2NjYtODg4OC04ODg4LTg4ODgtODg4ODg4ODg4ODg4IiwNCiAgImFpZCI6ICIwIiwNCiAgInNjeSI6ICJhdXRvIiwNCiAgIm5ldCI6ICJ3cyIsDQogICJ0eXBlIjogIm5vbmUiLA0KICAiaG9zdCI6ICIiLA0KICAicGF0aCI6ICIvIiwNCiAgInRscyI6ICJ0bHMiDQp9';

    const createTestApp = () => createApp({
        kv: new MemoryKVAdapter(),
        assetFetcher: null,
        logger: console,
        config: { configTtlSeconds: 60, shortLinkTtlSeconds: null }
    });

    const fetchConfig = (query = '', headers, input = vmessUrl) => {
        const app = createTestApp();
        return app.request(`http://localhost/singbox?config=${encodeURIComponent(input)}${query}`, { headers });
    };

    it('returns the 1.14 shape for sb_ver=1.14', async () => {
        const res = await fetchConfig('&sb_ver=1.14');
        expect(res.status).toBe(200);
        const json = await res.json();
        expect(json.route.default_http_client).toBe('rule-set-download');
        expect(json.outbounds.find(o => o.tag === 'DIRECT').domain_resolver).toBe('dns_direct');
    });

    it('returns the 1.14 shape for a sing-box 1.14 user-agent', async () => {
        const res = await fetchConfig('', {
            'User-Agent': 'SFA/1.14.0 (100; sing-box 1.14.0; language zh_Hans_CN)'
        });
        expect(res.status).toBe(200);
        const json = await res.json();
        expect(json.route.default_http_client).toBe('rule-set-download');
    });

    it('maps sb_ver=latest to the newest tier', async () => {
        const res = await fetchConfig('&sb_ver=latest');
        expect(res.status).toBe(200);
        const json = await res.json();
        expect(json.route.default_http_client).toBe('rule-set-download');
    });

    it('keeps download_detour for sb_ver=1.12', async () => {
        const res = await fetchConfig('&sb_ver=1.12');
        expect(res.status).toBe(200);
        const json = await res.json();
        expect(json).not.toHaveProperty('http_clients');
        json.route.rule_set.forEach(rs => {
            if (rs.type === 'remote') {
                expect(rs.download_detour).toBe('DIRECT');
            }
        });
    });

    it.each([
        ['&singbox_version=1.11.0', undefined, false, false],
        ['&singbox_version=1.12.0', undefined, false, false],
        ['&singbox_version=1.13.0', undefined, true, false],
        ['', { 'User-Agent': 'sing-box/1.13.0' }, true, false],
        ['&singbox_version=1.14.0', undefined, true, true]
    ])('gates native TLS pins and rule-set downloads by version (%s, %j)', async (query, headers, keepsPin, modern) => {
        const pin = [btoa('a'.repeat(32))];
        const hysteria = { type: 'hysteria', tag: 'Hysteria1', server: 'hy.example', server_port: 443,
            auth_str: 'fixture', up_mbps: 10, down_mbps: 20, tls: { enabled: true } };
        const pinned = { type: 'hysteria2', tag: 'Pinned', server: 'hy2.example', server_port: 443, password: 'fixture',
            tls: { enabled: true, certificate_public_key_sha256: pin } };
        const res = await fetchConfig(query, headers, JSON.stringify({ outbounds: [hysteria, pinned] }));
        expect(res.status).toBe(200);
        const config = await res.json();
        expect(config.outbounds.find(outbound => outbound.tag === hysteria.tag)).toEqual(hysteria);
        expect(config.outbounds.find(outbound => outbound.tag === pinned.tag)).toEqual(keepsPin ? pinned : undefined);
        const downloads = config.route.rule_set.filter(ruleSet => ruleSet.type === 'remote');
        expect(downloads.length).toBeGreaterThan(0);
        for (const ruleSet of downloads) expect(ruleSet.download_detour).toBe(modern ? undefined : 'DIRECT');
        expect(config.route.default_http_client).toBe(modern ? 'rule-set-download' : undefined);
    });

    it('falls back to the safe 1.12 tier when no version is detectable', async () => {
        const res = await fetchConfig();
        expect(res.status).toBe(200);
        const json = await res.json();
        expect(json).not.toHaveProperty('http_clients');
        json.route.rule_set.forEach(rs => {
            if (rs.type === 'remote') {
                expect(rs.download_detour).toBe('DIRECT');
            }
        });
    });
});
