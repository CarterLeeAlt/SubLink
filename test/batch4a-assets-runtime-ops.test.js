import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import yaml from 'js-yaml';
import { createApp } from '../src/app/createApp.jsx';
import { createFileAssetFetcher } from '../src/adapters/assets/fileAssetFetcher.js';
import { MemoryKVAdapter } from '../src/adapters/kv/memoryKv.js';
import { RedisKVAdapter } from '../src/adapters/kv/redisKv.js';
import { UpstashKVAdapter } from '../src/adapters/kv/upstashKv.js';
import { createNodeRuntime } from '../src/runtime/node.js';
import { createVercelRuntime } from '../src/runtime/vercel.js';
import { normalizeRuntime } from '../src/runtime/runtimeConfig.js';
import manifest from '../public/assets/manifest.json' with { type: 'json' };

vi.mock('ioredis', () => ({
    default: class Redis {
        constructor(...args) {
            this.args = args;
        }
    }
}));

const assetPaths = {
    '/assets/app.css': 'text/css',
    '/assets/fontawesome/css/all.min.css': 'text/css',
    '/assets/qrcode.min.js': 'text/javascript',
    '/assets/js-yaml.min.js': 'text/javascript',
    '/assets/alpine.min.js': 'text/javascript',
    '/assets/form.min.js': 'text/javascript',
    '/assets/fontawesome/webfonts/fa-solid-900.woff2': 'font/woff2',
    '/assets/fontawesome/webfonts/fa-brands-400.woff2': 'font/woff2'
};

describe('Local frontend assets', () => {
    const app = createApp({ assetFetcher: createFileAssetFetcher('public') });

    it('loads all six content-versioned entry points from the same origin', async () => {
        const response = await app.request('/');
        expect(response.status).toBe(200);
        const html = await response.text();
        const scriptTags = html.match(/<script\b[^>]*\bsrc\s*=[^>]*>/gi) ?? [];
        const stylesheetTags = html.match(/<link\b(?=[^>]*\brel\s*=\s*["']?stylesheet\b)[^>]*>/gi) ?? [];
        const resources = [...scriptTags, ...stylesheetTags].map((tag) => tag.match(/\b(?:src|href)\s*=\s*["']?([^\s"'>]+)/i)[1]);

        expect(resources).toHaveLength(6);
        expect(resources.sort()).toEqual(Object.keys(assetPaths).filter(url => !url.endsWith('.woff2'))
            .map(url => `${url}?v=${manifest[url.slice('/assets/'.length)]}`).sort());
        expect(scriptTags.find((tag) => tag.includes('alpine.min.js'))).toMatch(/\bdefer\b[^>]*onerror="window\.__alpineFailed=true"/);
    });

    it.each(Object.entries(assetPaths))('serves the generated and versioned %s with its MIME type', async (url, mime) => {
        const bytes = await readFile(`public${url}`);
        expect(bytes.length).toBeGreaterThan(0);
        const hash = createHash('sha256').update(bytes).digest('hex').slice(0, 8);
        expect(manifest[url.slice('/assets/'.length)]).toBe(hash);

        for (const resource of [url, `${url}?v=${hash}`]) {
            const response = await app.request(resource);
            expect(response.status).toBe(200);
            expect(response.headers.get('content-type')).toBe(mime);
            expect(Buffer.from(await response.arrayBuffer())).toEqual(bytes);
        }
    });

    it('only references the two shipped icon fonts', async () => {
        const css = await readFile('public/assets/fontawesome/css/all.min.css', 'utf8');
        expect(css).toContain('url(../webfonts/fa-solid-900.woff2)');
        expect(css).toContain('url(../webfonts/fa-brands-400.woff2)');
        expect(css).not.toMatch(/\.ttf\b/);
    });

    it('preserves favicon and third-party license routing and returns 404 for unavailable assets', async () => {
        const favicon = await app.request('/favicon.ico');
        expect(favicon.status).toBe(200);
        expect(favicon.headers.get('content-type')).toBe('image/x-icon');
        const licenses = await app.request('/third-party-licenses.txt');
        expect(licenses.status).toBe(200);
        expect(licenses.headers.get('content-type')).toBe('text/plain');
        expect(await licenses.text()).toContain('MIT');
        expect((await app.request('/assets/missing.css')).status).toBe(404);
        expect((await createApp().request('/assets/app.css')).status).toBe(404);
    });
});

describe('File asset path confinement', () => {
    let fixture;
    let root;
    let fetchAsset;

    beforeAll(async () => {
        fixture = await mkdtemp(path.join(process.cwd(), 'node_modules', 'sublink-assets-'));
        root = path.join(fixture, 'public');
        const sibling = path.join(fixture, 'public-secret');
        await Promise.all([mkdir(root), mkdir(sibling)]);
        await Promise.all([
            writeFile(path.join(root, 'index.html'), '<p>Index</p>'),
            writeFile(path.join(root, 'with spaces.txt'), 'Static file'),
            writeFile(path.join(root, 'test.woff'), Buffer.from('font fixture')),
            writeFile(path.join(root, 'test.ttf'), Buffer.from('font fixture')),
            writeFile(path.join(sibling, 'leak.txt'), 'Outside the static directory'),
            symlink(sibling, path.join(root, 'outside'), 'junction')
        ]);
        fetchAsset = createFileAssetFetcher(root);
    });

    afterAll(async () => {
        if (fixture) await rm(fixture, { recursive: true, force: true });
    });

    it.each([
        ['/', 'text/html'],
        ['/with%20spaces.txt', 'text/plain'],
        ['/test.woff', 'font/woff'],
        ['/test.ttf', 'font/ttf']
    ])('serves valid path %s', async (url, mime) => {
        const response = await fetchAsset(new Request(`http://localhost${url}`));
        expect(response.status).toBe(200);
        expect(response.headers.get('content-type')).toBe(mime);
    });

    it.each([
        '/../public-secret/leak.txt',
        '/%2e%2e%2fpublic-secret/leak.txt',
        '/nested/..%2fwith%20spaces.txt',
        '/outside/leak.txt',
        '/index.html%00',
        '/invalid%zz',
        '/%2e%2e%5cpublic-secret/leak.txt',
        '/%2f',
        '/missing.txt'
    ])('denies out-of-scope or invalid path %s', async (url) => {
        const response = await fetchAsset(new Request(`http://localhost${url}`));
        expect(response.status).toBe(404);
        expect(await response.text()).toBe('Not found');
    });

    it.each([createNodeRuntime, createVercelRuntime])('honors STATIC_DIR', async (createRuntime) => {
        const { assetFetcher } = createRuntime({ STATIC_DIR: root });
        const response = await assetFetcher(new Request('http://localhost/with%20spaces.txt'));
        expect(await response.text()).toBe('Static file');
    });
});

describe.each([
    ['Node', createNodeRuntime],
    ['Vercel', createVercelRuntime]
])('%s server runtime', (_name, createRuntime) => {
    it('uses the default static directory and optional memory fallback', async () => {
        const runtime = createRuntime({});
        expect(runtime.kv).toBeInstanceOf(MemoryKVAdapter);
        expect((await runtime.assetFetcher(new Request('http://localhost/favicon.ico'))).status).toBe(200);
        expect(createRuntime({ DISABLE_MEMORY_KV: 'true' }).kv).toBeNull();
    });

    it.each([
        [{}, undefined, null],
        [{ CONFIG_TTL_SECONDS: '0', SHORT_LINK_TTL_SECONDS: '0' }, 0, null],
        [{ CONFIG_TTL_SECONDS: '3600', SHORT_LINK_TTL_SECONDS: '600' }, 3600, 600],
        [{ CONFIG_TTL_SECONDS: 'invalid', SHORT_LINK_TTL_SECONDS: '-1' }, undefined, null],
        [{ CONFIG_TTL_SECONDS: '', SHORT_LINK_TTL_SECONDS: 'Infinity' }, undefined, null]
    ])('parses TTLs from %j', (env, configTtlSeconds, shortLinkTtlSeconds) => {
        const runtime = createRuntime(env);
        expect(runtime.config).toEqual({ configTtlSeconds, shortLinkTtlSeconds });
        const normalized = normalizeRuntime(runtime);
        expect(normalized.config.configTtlSeconds).toBe(configTtlSeconds ?? 2592000);
    });

    it('prefers Redis URL, then Redis host and port, then Upstash', () => {
        const upstash = { KV_REST_API_URL: 'https://kv.example.test', KV_REST_API_TOKEN: 'test-token' };
        const host = { REDIS_HOST: 'redis.example.test', REDIS_PORT: '6380' };
        const redisOptionsEnv = {
            REDIS_KEY_PREFIX: 'sublink', REDIS_TLS: 'true', REDIS_USERNAME: 'test-user', REDIS_PASSWORD: 'test-password'
        };
        const commonOptions = { tls: {}, username: 'test-user', password: 'test-password' };

        const redisUrl = 'rediss://redis-url.example.test:6379';
        const byUrl = createRuntime({ ...upstash, ...host, ...redisOptionsEnv, REDIS_URL: redisUrl }).kv;
        expect(byUrl).toBeInstanceOf(RedisKVAdapter);
        expect(byUrl.client.args).toEqual([redisUrl, commonOptions]);
        expect(byUrl.formatKey('key')).toBe('sublink:key');

        const byHost = createRuntime({ ...upstash, ...host, ...redisOptionsEnv, DISABLE_MEMORY_KV: 'true' }).kv;
        expect(byHost).toBeInstanceOf(RedisKVAdapter);
        expect(byHost.client.args).toEqual([{ ...commonOptions, host: host.REDIS_HOST, port: 6380 }]);

        const byUpstash = createRuntime({ ...upstash, REDIS_HOST: host.REDIS_HOST, DISABLE_MEMORY_KV: 'true' }).kv;
        expect(byUpstash).toBeInstanceOf(UpstashKVAdapter);
        expect(createRuntime({ KV_REST_API_URL: upstash.KV_REST_API_URL }).kv).toBeInstanceOf(MemoryKVAdapter);
    });
});

describe('Self-hosted operations', () => {
    it('enables restart, safe RDB-to-AOF upgrade migration, and persistent append-only writes', async () => {
        const compose = yaml.load(await readFile('docker-compose.yml', 'utf8'));
        expect(compose.services.worker.restart).toBe('unless-stopped');
        const redisCommand = compose.services.redis.command;
        expect(Array.isArray(redisCommand)).toBe(true);
        const startupScript = redisCommand[redisCommand.length - 1];
        expect(startupScript).toContain('/data/dump.rdb');
        expect(startupScript).toContain('setpriv --reuid=redis --regid=redis --clear-groups --');
        expect(startupScript).not.toContain('su-exec');
        expect(startupScript).toContain('= "PONG"');
        expect(startupScript).toContain('redis-cli -e -s /tmp/redis-migrate.sock CONFIG SET appendonly yes');
        expect(startupScript).toContain('SHUTDOWN NOSAVE');
        expect(startupScript).toContain('exec docker-entrypoint.sh redis-server /usr/local/etc/redis/redis.conf');
        const redisConfig = await readFile('redis.conf', 'utf8');
        expect(redisConfig).toMatch(/^appendonly yes\r?$/m);
        expect(redisConfig).toMatch(/^appendfsync everysec\r?$/m);
    });

    it('builds assets for both server targets and requires Node 22', async () => {
        const project = JSON.parse(await readFile('package.json', 'utf8'));
        expect(project.engines.node).toBe('>=22');
        expect(project.scripts['build:assets']).toBe('node scripts/build-assets.mjs');
        expect(project.scripts.build).toMatch(/^npm run build:assets && /);
        expect(project.scripts['build:node']).toMatch(/^npm run build:assets && /);
        expect(project.scripts['check:clients']).toMatch(/^npm run build:assets && esbuild scripts\/check-clients\.js /);
        const dockerfile = await readFile('Dockerfile', 'utf8');
        expect(dockerfile).toContain('RUN npm run build:node');
        expect(dockerfile).toContain('COPY --from=builder /app/public ./public');
    });

    it('aborts a release when tests fail, before version changes or pushes', async () => {
        const release = await readFile('scripts/release.sh', 'utf8');
        const gate = release.match(/^npm test \|\| \{[\s\S]*?\bexit 1\r?\n\}/m);
        expect(gate).not.toBeNull();
        const version = release.indexOf('npm version ');
        const push = release.indexOf('git push ');
        expect(gate.index).toBeLessThan(version);
        expect(version).toBeLessThan(push);
    });
});
