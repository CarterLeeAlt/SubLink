/** @jsxRuntime automatic */
/** @jsxImportSource hono/jsx */
import { Hono } from 'hono';
import { Layout } from '../components/Layout.jsx';
import { Navbar } from '../components/Navbar.jsx';
import { Form } from '../components/Form.jsx';
import { Footer } from '../components/Footer.jsx';
import { UpdateChecker } from '../components/UpdateChecker.jsx';
import { SingboxConfigBuilder } from '../builders/SingboxConfigBuilder.js';
import { ClashConfigBuilder } from '../builders/ClashConfigBuilder.js';
import mihomoContract from '../config/mihomo-contract.json' with { type: 'json' };
import { SurgeConfigBuilder } from '../builders/SurgeConfigBuilder.js';
import { createTranslator, resolveLanguage } from '../i18n/index.js';
import { encodeBase64, tryDecodeSubscriptionLines } from '../utils.js';
import { APP_NAME, APP_SUBTITLE } from '../constants.js';
import { SHORT_CODE_PATTERN, ShortLinkService } from '../services/shortLinkService.js';
import { ConfigStorageService } from '../services/configStorageService.js';
import { ServiceError, InvalidPayloadError, MissingDependencyError, NotFoundError } from '../services/errors.js';
import { fetchSubscriptionText } from '../parsers/subscription/httpSubscriptionFetcher.js';
import { normalizeRuntime } from '../runtime/runtimeConfig.js';
import { PREDEFINED_RULE_SETS, SING_BOX_CONFIG, SING_BOX_CONFIG_V1_11, generateSubconverterConfig } from '../config/index.js';

const DEFAULT_USER_AGENT = 'curl/7.74.0';
const SHORT_LINK_ROUTES = { b: 'singbox', c: 'clash', x: 'xray', s: 'surge' };
const XRAY_PROXY_URI = /^(ss|ssr|vmess|vless|trojan|hysteria|hysteria2|hy2|tuic|anytls|socks[45]?|wireguard|https?):\/\/\S/i;

export function createApp(bindings = {}) {
    const runtime = normalizeRuntime(bindings);
    const services = {
        shortLinks: runtime.kv ? new ShortLinkService(runtime.kv, { shortLinkTtlSeconds: runtime.config.shortLinkTtlSeconds }) : null,
        configStorage: runtime.kv ? new ConfigStorageService(runtime.kv, { configTtlSeconds: runtime.config.configTtlSeconds }) : null
    };

    const app = new Hono();

    app.use('*', async (c, next) => {
        const acceptLanguage = getRequestHeader(c.req, 'Accept-Language');
        const lang = c.req.query('lang') || acceptLanguage?.split(',')[0] || 'zh-CN';
        c.set('lang', lang);
        c.set('t', createTranslator(lang));
        await next();
    });

    app.get('/', (c) => {
        const t = c.get('t');
        const lang = resolveLanguage(c.get('lang'));
        const subtitle = APP_SUBTITLE[lang] || APP_SUBTITLE['zh-CN'];

        return c.html(
            <Layout title={t('pageTitle')} description={t('pageDescription')} keywords={t('pageKeywords')}>
                <div class="flex flex-col min-h-screen">
                    <Navbar />
                    <main class="flex-1">
                        <div class="container mx-auto px-4 py-8 pt-24">
                            <div class="max-w-4xl mx-auto">
                                <div class="text-center mb-12 pt-8">
                                    <h1 class="text-4xl md:text-5xl font-bold text-gray-900 dark:text-white mb-4 tracking-tight">
                                        {APP_NAME}
                                    </h1>
                                    <p class="text-lg text-gray-600 dark:text-gray-400 max-w-2xl mx-auto">
                                        {subtitle}
                                    </p>
                                </div>
                                <Form t={t} lang={lang} />
                            </div>
                        </div>
                    </main>
                    <Footer />
                    <UpdateChecker />
                </div>
            </Layout>
        );
    });

    async function renderSingbox(c, params) {
        const config = params.get('config');
        if (!config) throw new InvalidPayloadError('Missing config parameter');

        const {
            selectedRules,
            customRules,
            lang,
            ua,
            groupByCountry,
            includeAutoSelect,
            enableClashUI,
            externalController,
            externalUiDownloadUrl,
            configId
        } = readBuilderOptions(c, params);
        const requestedVersion = params.get('singbox_version') || params.get('sb_version') || params.get('sb_ver');
        const singboxConfigVersion = resolveSingboxConfigVersion(requestedVersion, getRequestHeader(c.req, 'User-Agent'));

        const baseConfig = await loadCustomBaseConfig('singbox_', configId, services.configStorage)
            ?? (singboxConfigVersion === '1.11' ? SING_BOX_CONFIG_V1_11 : SING_BOX_CONFIG);

        const builder = new SingboxConfigBuilder(
            config,
            selectedRules,
            customRules,
            baseConfig,
            lang,
            ua,
            groupByCountry,
            enableClashUI,
            externalController,
            externalUiDownloadUrl,
            singboxConfigVersion,
            includeAutoSelect
        );
        await builder.build();
        const userinfo = builder.getSubscriptionUserinfo();
        if (userinfo) c.header('subscription-userinfo', userinfo);
        return c.json(builder.config);
    }

    async function renderClash(c, params) {
        const config = params.get('config');
        if (!config) throw new InvalidPayloadError('Missing config parameter');

        const {
            selectedRules,
            customRules,
            lang,
            ua,
            groupByCountry,
            includeAutoSelect,
            enableClashUI,
            externalController,
            externalUiDownloadUrl,
            configId
        } = readBuilderOptions(c, params);
        const baseConfig = await loadCustomBaseConfig('clash_', configId, services.configStorage);

        const builder = new ClashConfigBuilder(
            config,
            selectedRules,
            customRules,
            baseConfig,
            lang,
            ua,
            groupByCountry,
            enableClashUI,
            externalController,
            externalUiDownloadUrl,
            includeAutoSelect
        );
        const output = await builder.build();
        const userinfo = builder.getSubscriptionUserinfo();
        const headers = { 'Content-Type': 'text/yaml; charset=utf-8', 'X-Mihomo-Version': mihomoContract.version, 'X-Sublink-Contract': mihomoContract.contract };
        if (userinfo) headers['subscription-userinfo'] = userinfo;
        return c.text(output, 200, headers);
    }

    async function renderSurge(c, params, subscriptionUrl) {
        const config = params.get('config');
        if (!config) throw new InvalidPayloadError('Missing config parameter');

        const { selectedRules, customRules, lang, ua, groupByCountry, includeAutoSelect, configId } = readBuilderOptions(c, params);
        const baseConfig = await loadCustomBaseConfig('surge_', configId, services.configStorage);

        const builder = new SurgeConfigBuilder(
            config,
            selectedRules,
            customRules,
            baseConfig,
            lang,
            ua,
            groupByCountry,
            includeAutoSelect
        );
        builder.setSubscriptionUrl(subscriptionUrl);
        const output = await builder.build();
        const userinfo = builder.getSubscriptionUserinfo();
        if (userinfo) c.header('subscription-userinfo', userinfo);
        return c.text(output);
    }

    const renderFromQuery = (render) => async (c) => {
        try {
            const url = new URL(c.req.url);
            return await render(c, url.searchParams, c.req.url);
        } catch (error) {
            return handleError(c, error, runtime.logger);
        }
    };

    app.get('/singbox', renderFromQuery(renderSingbox));
    app.get('/clash', renderFromQuery(renderClash));
    app.get('/surge', renderFromQuery(renderSurge));
    app.get('/xray', renderFromQuery(renderXray));

    app.get('/subconverter', (c) => {
        try {
            const rawSelectedRules = c.req.query('selectedRules');
            let selectedRules;

            if (!rawSelectedRules) {
                selectedRules = PREDEFINED_RULE_SETS.balanced;
            } else if (Object.hasOwn(PREDEFINED_RULE_SETS, rawSelectedRules)) {
                selectedRules = PREDEFINED_RULE_SETS[rawSelectedRules];
            } else {
                try {
                    const parsed = JSON.parse(rawSelectedRules);
                    if (Array.isArray(parsed)) {
                        selectedRules = parsed;
                    } else {
                        return c.text('Invalid selectedRules: must be a preset name (minimal, balanced, comprehensive) or a JSON array', 400);
                    }
                } catch {
                    return c.text(`Invalid selectedRules: "${rawSelectedRules}" is not a valid preset name or JSON array. Valid presets: minimal, balanced, comprehensive`, 400);
                }
            }

            const includeAutoSelect = parseBooleanFlag(c.req.query('include_auto_select'));
            const groupByCountry = parseBooleanFlag(c.req.query('group_by_country'));
            const customRules = parseJsonArray(c.req.query('customRules'));
            const lang = c.get('lang');

            const config = generateSubconverterConfig({
                selectedRules,
                customRules,
                lang,
                includeAutoSelect,
                groupByCountry
            });

            return c.text(config, 200, {
                'Content-Type': 'text/plain; charset=utf-8'
            });
        } catch (error) {
            return handleError(c, error, runtime.logger);
        }
    });

    async function renderXray(c, params) {
        const inputString = params.get('config');
        if (!inputString) throw new InvalidPayloadError('Missing config parameter');

        const finalProxyList = [];
        let subscriptionUserinfo;
        const headers = { 'User-Agent': readUserAgent(c, params) };

        for (const line of inputString.split('\n')) {
            const input = line.trim();
            if (!input) continue;

            let processed;
            if (/^https?:\/\//i.test(input)) {
                try {
                    const { text, response } = await fetchSubscriptionText(input, { headers });
                    subscriptionUserinfo ||= response.headers.get('subscription-userinfo');
                    processed = tryDecodeSubscriptionLines(text, { decodeUriComponent: true });
                } catch (error) {
                    runtime.logger.warn('Failed to fetch the proxy', error);
                    continue;
                }
            } else {
                processed = tryDecodeSubscriptionLines(input);
            }

            for (const node of Array.isArray(processed) ? processed : [processed]) {
                if (XRAY_PROXY_URI.test(node)) finalProxyList.push(node);
            }
        }

        if (!finalProxyList.length) throw new InvalidPayloadError('No valid proxy nodes');

        if (subscriptionUserinfo) c.header('subscription-userinfo', subscriptionUserinfo);
        return c.text(encodeBase64(finalProxyList.join('\n')));
    }

    // POST keeps long subscription URLs out of the request line, which
    // Cloudflare rejects with 414 past its URI limit; GET stays for API callers.
    const shortenHandler = (readParams) => async (c) => {
        try {
            const { url, shortCode } = await readParams(c);
            if (!url || typeof url !== 'string') {
                return c.text('Missing URL parameter', 400);
            }
            let parsedUrl;
            try {
                parsedUrl = new URL(url);
            } catch {
                return c.text('Invalid URL parameter', 400);
            }
            if (!parsedUrl.searchParams.get('config')?.trim()) {
                throw new InvalidPayloadError('Missing config parameter');
            }

            const shortLinks = requireShortLinkService(services.shortLinks);
            const code = await shortLinks.createShortLink(parsedUrl.search, shortCode);
            return c.text(code);
        } catch (error) {
            return handleError(c, error, runtime.logger);
        }
    };

    app.get('/shorten-v2', shortenHandler(async (c) => ({ url: c.req.query('url'), shortCode: c.req.query('shortCode') })));
    app.post('/shorten-v2', shortenHandler(async (c) => (await c.req.json().catch(() => null)) ?? {}));

    const renderShortLink = (render) => async (c) => {
        try {
            const code = c.req.param('code');
            const shortLinks = requireShortLinkService(services.shortLinks);
            const originalParam = await shortLinks.resolveShortCode(code);
            if (!originalParam) return c.text('Short URL not found', 404);

            return await render(c, new URLSearchParams(originalParam), c.req.url);
        } catch (error) {
            return handleError(c, error, runtime.logger);
        }
    };

    app.get('/s/:code', renderShortLink(renderSurge));
    app.get('/b/:code', renderShortLink(renderSingbox));
    app.get('/c/:code', renderShortLink(renderClash));
    app.get('/x/:code', renderShortLink(renderXray));

    app.post('/config', async (c) => {
        try {
            const payload = await c.req.json().catch(() => null);
            if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
                throw new InvalidPayloadError('Request body must be a JSON object');
            }
            const { type, content } = payload;
            const storage = requireConfigStorage(services.configStorage);
            const configId = await storage.saveConfig(type, content);
            return c.text(configId);
        } catch (error) {
            return handleError(c, error, runtime.logger);
        }
    });

    app.get('/resolve', async (c) => {
        try {
            const shortUrl = c.req.query('url');
            const t = c.get('t');
            if (!shortUrl) return c.text(t('missingUrl'), 400);

            let urlObj;
            try {
                urlObj = new URL(shortUrl);
            } catch {
                return c.text(t('invalidShortUrl'), 400);
            }
            const pathParts = urlObj.pathname.split('/');
            const [, prefix, shortCode] = pathParts;
            if (urlObj.origin !== new URL(c.req.url).origin || pathParts.length !== 3 ||
                !Object.hasOwn(SHORT_LINK_ROUTES, prefix) || !SHORT_CODE_PATTERN.test(shortCode)) {
                return c.text(t('invalidShortUrl'), 400);
            }

            const shortLinks = requireShortLinkService(services.shortLinks);
            const originalParam = await shortLinks.resolveShortCode(shortCode);
            if (!originalParam) return c.text(t('shortUrlNotFound'), 404);

            const originalUrl = `${urlObj.origin}/${SHORT_LINK_ROUTES[prefix]}${originalParam}`;
            return c.json({ originalUrl });
        } catch (error) {
            return handleError(c, error, runtime.logger);
        }
    });

    app.get('/favicon.ico', async (c) => {
        if (!runtime.assetFetcher) {
            return c.notFound();
        }
        try {
            return await runtime.assetFetcher(c.req.raw);
        } catch (error) {
            runtime.logger.warn('Asset fetch failed', error);
            return c.notFound();
        }
    });

    return app;
}

function readUserAgent(c, params) {
    return params.get('ua') || getRequestHeader(c.req, 'User-Agent') || DEFAULT_USER_AGENT;
}

function readBuilderOptions(c, params) {
    // Explicit disable must prevent leftover controller parameters from turning Clash API back on.
    const clashUiDisabled = params.get('enable_clash_ui') === 'false';
    return {
        selectedRules: parseSelectedRules(params.get('selectedRules')),
        customRules: parseJsonArray(params.get('customRules')),
        lang: params.get('lang') || c.get('lang'),
        ua: readUserAgent(c, params),
        groupByCountry: parseBooleanFlag(params.get('group_by_country')),
        includeAutoSelect: parseBooleanFlag(params.get('include_auto_select')),
        enableClashUI: parseBooleanFlag(params.get('enable_clash_ui')),
        externalController: clashUiDisabled ? null : params.get('external_controller'),
        externalUiDownloadUrl: clashUiDisabled ? null : params.get('external_ui_download_url'),
        configId: params.get('configId')
    };
}

export function parseSelectedRules(raw) {
    if (!raw) return [];

    // 首先检查是否是预设名称 (minimal, balanced, comprehensive)
    // 这确保向后兼容主分支的 API 行为
    if (typeof raw === 'string' && Object.hasOwn(PREDEFINED_RULE_SETS, raw)) {
        return PREDEFINED_RULE_SETS[raw];
    }

    // 尝试解析为 JSON 数组
    try {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        // 解析失败，回退到 minimal 预设
        console.warn(`Failed to parse selectedRules: ${raw}, falling back to minimal`);
        return PREDEFINED_RULE_SETS.minimal;
    }
}

function parseJsonArray(raw) {
    if (!raw) return [];
    try {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        return [];
    }
}

function parseBooleanFlag(value) {
    return value === 'true' || value === true;
}

function parseSemverLike(value) {
    if (typeof value !== 'string') {
        return null;
    }
    const trimmed = value.trim();
    if (!trimmed) {
        return null;
    }
    const match = trimmed.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
    if (!match) {
        return null;
    }
    return {
        major: Number(match[1]),
        minor: Number(match[2]),
        patch: match[3] ? Number(match[3]) : 0
    };
}

function isSingboxLegacyConfig(version) {
    if (!version || Number.isNaN(version.major) || Number.isNaN(version.minor)) {
        return false;
    }
    if (version.major !== 1) {
        return version.major < 1;
    }
    return version.minor < 12;
}

// 1.14 swaps rule-set download_detour for http_client, which older clients
// reject as an unknown field, so it needs its own config tier.
function isSingboxModernConfig(version) {
    if (!version || Number.isNaN(version.major) || Number.isNaN(version.minor)) {
        return false;
    }
    if (version.major !== 1) {
        return version.major > 1;
    }
    return version.minor >= 14;
}

function resolveSingboxConfigTier(version) {
    if (isSingboxLegacyConfig(version)) return '1.11';
    return isSingboxModernConfig(version) ? '1.14' : '1.12';
}

function resolveSingboxConfigVersion(requestedVersion, userAgent) {
    const normalizedRequested = typeof requestedVersion === 'string' ? requestedVersion.trim().toLowerCase() : '';
    if (normalizedRequested && normalizedRequested !== 'auto') {
        if (normalizedRequested === 'legacy') return '1.11';
        if (normalizedRequested === 'latest') return '1.14';
        const parsed = parseSemverLike(normalizedRequested);
        if (parsed) {
            return resolveSingboxConfigTier(parsed);
        }
    }

    if (typeof userAgent === 'string' && userAgent) {
        const uaMatch = userAgent.match(/sing-box\/(\d+\.\d+(?:\.\d+)?)/i) || userAgent.match(/sing-box\s+(\d+\.\d+(?:\.\d+)?)/i);
        const versionString = uaMatch?.[1];
        const parsed = versionString ? parseSemverLike(versionString) : null;
        if (parsed) {
            return resolveSingboxConfigTier(parsed);
        }
    }

    return '1.12';
}

function getRequestHeader(request, name) {
    if (!request || !name) {
        return undefined;
    }

    try {
        const value = request.header(name);
        if (value !== undefined) {
            return value;
        }
    } catch {
        // Fallback if HonoRequest.header cannot read from the raw request.
    }

    const headers = request.raw?.headers;
    if (!headers) {
        return undefined;
    }

    if (typeof headers.get === 'function') {
        return headers.get(name) ?? headers.get(name.toLowerCase()) ?? undefined;
    }

    if (typeof headers === 'object') {
        const lowerName = name.toLowerCase();
        const headerValue = headers[lowerName] ?? headers[name];
        if (Array.isArray(headerValue)) {
            return headerValue[0];
        }
        return headerValue;
    }

    return undefined;
}

function requireShortLinkService(service) {
    if (!service) {
        throw new MissingDependencyError('Short link functionality is unavailable');
    }
    return service;
}

function requireConfigStorage(service) {
    if (!service) {
        throw new MissingDependencyError('Config storage functionality is unavailable');
    }
    return service;
}

async function loadCustomBaseConfig(prefix, configId, configStorage) {
    if (!configId?.startsWith(prefix)) return;

    const config = await requireConfigStorage(configStorage).getConfigById(configId);
    if (config == null) {
        throw new NotFoundError('Custom base config not found or expired');
    }
    return config;
}

function handleError(c, error, logger) {
    if (error instanceof ServiceError) {
        return c.text(error.message, error.status);
    }
    logger.error?.('Unhandled error', error);
    return c.text(`Error: ${error.message}`, 500);
}
