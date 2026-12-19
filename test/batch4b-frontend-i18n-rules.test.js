import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFile, stat } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';
import yaml from 'js-yaml';
import { createApp } from '../src/app/createApp.jsx';
import { MemoryKVAdapter } from '../src/adapters/kv/memoryKv.js';
import { Form } from '../src/components/Form.jsx';
import { customRulesData } from '../src/components/customRulesLogic.js';
import { formLogicFn } from '../src/components/formLogic.js';
import { PREDEFINED_RULE_SETS, UNIFIED_RULES } from '../src/config/rules.js';
import { createTranslator, resolveLanguage, translations } from '../src/i18n/index.js';
import { parseSurgeConfigInput } from '../src/utils/surgeConfigParser.js';

const origin = 'https://sublink.example';
const node = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#Test';
const customRules = [{ name: 'Work', domain_suffix: 'work.example' }];
const surgeIni = '[General] ; comment\nloglevel = notify // comment\n[Proxy]\nTest = direct ; comment';
const t = createTranslator('en-US');
const subscription = (params = {}) => new URL(`/clash?${new URLSearchParams({ config: node, ...params })}`, origin);

function setupForm({ lang, path = '/', draft = {} } = {}) {
    const location = new URL(path, origin);
    const window = Object.assign(new EventTarget(), {
        location, PREDEFINED_RULE_SETS, APP_LANG: lang, APP_TRANSLATIONS: translations['en-US'], jsyaml: yaml,
        history: { replaceState: vi.fn((_, __, url) => { location.href = new URL(url, location).href; }) }
    });
    vi.stubGlobal('window', window);
    vi.stubGlobal('localStorage', { getItem: key => draft[key] ?? null, setItem: vi.fn(), removeItem: vi.fn() });
    vi.stubGlobal('alert', vi.fn());
    vi.stubGlobal('confirm', vi.fn(() => true));
    vi.useFakeTimers();
    const element = Object.assign(new EventTarget(), { querySelector: () => null });
    formLogicFn();
    const form = window.formData();
    const watches = new Map();
    Object.assign(form, { $el: element, $watch() {} });
    form.init();
    const editor = Object.assign(customRulesData(), {
        $watch: (key, callback) => watches.set(key, callback),
        $dispatch: (type, detail) => element.dispatchEvent(new CustomEvent(type, { detail }))
    });
    editor.init();
    window.addEventListener('restore-custom-rules', event => editor.restoreRules(event.detail.rules));
    return { form, editor, window, watches };
}

afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
});

describe('rule selection and translations', () => {
    it('limits translations to zh-CN and en-US and falls back removed locales to zh-CN', () => {
        expect(Object.keys(translations).sort()).toEqual(['en-US', 'zh-CN']);
        expect(resolveLanguage('en')).toBe('en-US');
        expect(resolveLanguage('en-GB')).toBe('en-US');
        expect(resolveLanguage('zh-CN')).toBe('zh-CN');
        expect(resolveLanguage('fa')).toBe('zh-CN');
        expect(resolveLanguage('ru')).toBe('zh-CN');
    });

    it.each(['zh-CN', 'en-US'])('provides all translations in %s', (lang) => {
        const keys = Object.keys(translations['zh-CN']).sort();
        const outbounds = Object.keys(translations['zh-CN'].outboundNames).sort();
        const messages = translations[lang];
        expect(Object.keys(messages).sort()).toEqual(keys);
        expect(Object.keys(messages.outboundNames).sort()).toEqual(outbounds);
        const translate = createTranslator(lang);
        for (const rule of UNIFIED_RULES) {
            expect(messages.outboundNames).toHaveProperty(rule.name);
            expect(translate(`outboundNames.${rule.name}`)).toBe(messages.outboundNames[rule.name]);
        }
        for (const label of Object.values(messages.outboundNames)) {
            expect(label).not.toMatch(/^(?:𝕏|✴️|🏠|👆)\s/);
        }
        expect(messages.enableClashUITip).toMatch(/Clash/);
        expect(messages.enableClashUITip).toMatch(/SingBox/);
        expect(messages.enableClashUITip).toMatch(/Dashboard/);
        expect(messages.enableClashUITip).toMatch(/9090/);
        expect(messages.externalControllerPlaceholder).toContain('0.0.0.0:9090');
        expect(messages.customRuleSrcIPCIDRTooltip).toContain('SRC-IP');
        expect(messages.customRuleSrcIPCIDRTooltip).toContain('CIDR');
        expect(messages.customRuleSrcIPCIDRTooltip).not.toContain('/32');
        expect(messages.customRuleProtocolPlaceholder).toContain('quic,http,ssh');
        expect(messages.customRuleProtocolPlaceholder).not.toContain('dns');
        for (const term of ['sing-box', 'Surge', 'HTTP', 'HTTPS', 'QUIC', 'Clash', 'ssh']) {
            expect(messages.customRuleProtocolTooltip).toContain(term);
        }
    });

    it.each(['clash', 'singbox', 'surge', 'subconverter'])('distinguishes empty and omitted selections in /%s', async (route) => {
        const app = createApp();
        const request = async (selectedRules) => {
            const params = new URLSearchParams({ config: node, customRules: JSON.stringify(customRules), lang: 'en-US' });
            if (selectedRules !== undefined) params.set('selectedRules', selectedRules);
            const response = await app.request(`/${route}?${params}`);
            expect(response.status).toBe(200);
            const text = await response.text();
            return route === 'surge' ? text.replace(/^#!MANAGED-CONFIG[^\n]*\n/, '') : text;
        };
        const empty = await request('[]');
        const omitted = await request();
        expect(omitted).toBe(await request('balanced'));
        expect(omitted).toBe(await request(''));
        expect(empty).toBe(await request('["Private"]'));
        expect(empty).toBe(await request('["Bilibili"]'));
        expect(empty).toBe(await request('["Cloud Services"]'));
        expect(empty).toBe(await request('["Private","Bilibili","Cloud Services"]'));
        const legacyWithChina = await request('["Bilibili","Cloud Services","Location:CN"]');
        expect(legacyWithChina).toBe(await request('["Location:CN"]'));
        expect(legacyWithChina).not.toContain('Bilibili');
        expect(legacyWithChina).not.toContain('Cloud Services');
        const streaming = UNIFIED_RULES.find(rule => rule.name === 'Streaming');
        expect(streaming.site_rules).toContain('primevideo');
        expect(streaming.site_rules).not.toContain('amazon');
        const fallback = t('outboundNames.Fall Back');
        for (const name of PREDEFINED_RULE_SETS.balanced.map(key => t(`outboundNames.${key}`))) {
            expect(omitted).toContain(name);
            expect(empty).not.toContain(name);
        }

        if (route === 'singbox') {
            const { route: routing } = JSON.parse(empty);
            expect(routing.final).toBe(fallback);
            expect(routing.rules).toEqual(expect.arrayContaining([
                expect.objectContaining({ domain: expect.arrayContaining(['captive.apple.com']), outbound: 'DIRECT' }),
                { domain_suffix: ['work.example'], outbound: 'Work' }
            ]));
            expect(routing.rules.filter(rule => rule.rule_set || rule.ip_is_private)).toEqual([
                { rule_set: ['private'], action: 'resolve', server: 'dns_local' },
                { rule_set: ['private'], outbound: 'DIRECT' },
                { ip_is_private: true, outbound: 'DIRECT' }
            ]);
            return;
        }

        const expected = {
            clash: ['DOMAIN,captive.apple.com,DIRECT', 'DOMAIN-SUFFIX,work.example,Work', `MATCH,${fallback}`],
            surge: ['DOMAIN,captive.apple.com,DIRECT', 'DOMAIN-SUFFIX,work.example,Work', `FINAL,${fallback}`],
            subconverter: ['ruleset=DIRECT,[]DOMAIN,captive.apple.com', 'ruleset=Work,[]DOMAIN-SUFFIX,work.example', `ruleset=${fallback},[]FINAL`]
        };
        for (const line of expected[route]) expect(empty).toContain(line);
        if (route === 'clash') expect(Object.keys(yaml.load(empty)['rule-providers'])).toEqual(['private', 'private-ip']);
    });

    it.each(['clash', 'singbox', 'surge', 'subconverter'])('routes financial service hosts and fallback domains ahead of Non-China in /%s', async (route) => {
        const app = createApp();
        const params = new URLSearchParams({ config: node, selectedRules: 'balanced', lang: 'en-US' });
        const response = await app.request(`/${route}?${params}`);
        expect(response.status).toBe(200);
        const text = await response.text();
        const financial = t('outboundNames.Financial');
        const nonChina = t('outboundNames.Non-China');
        const fallback = t('outboundNames.Fall Back');
        const domainMatches = [
            ['domain', 'DOMAIN', ['dquery.sintral.io', 'dquery.sintral.me', 'bopenapi.bgwapi.io', 'kastfinance.app.link']],
            ['domain_suffix', 'DOMAIN-SUFFIX', ['bitget.site', 'bitkeep.com', 'bitkeep.top', 'bitkeep.vip', 'bwb.online',
                'kastapi.com', 'kast.finance', 'kastcard.com', 'plasma-one.tech', 'privy.io', 'binance.click']]
        ];
        const expectedMatches = domainMatches.flatMap(([field, type, domains]) =>
            domains.map(domain => ({ field, matcher: `${type},${domain}`, domain })));

        if (route === 'singbox') {
            const { route: routing } = JSON.parse(text);
            const nonChinaIdx = routing.rules.findIndex(rule => rule.outbound === nonChina);
            expect(nonChinaIdx).toBeGreaterThan(-1);
            for (const { field, domain } of expectedMatches) {
                const idx = routing.rules.findIndex(rule => rule.outbound === financial && rule[field]?.includes(domain));
                expect(idx).toBeGreaterThan(-1);
                expect(idx).toBeLessThan(nonChinaIdx);
            }
            expect(routing.final).toBe(fallback);
            return;
        }

        if (route === 'clash') {
            const parsed = yaml.load(text);
            const nonChinaIdx = parsed.rules.findIndex(rule => rule.endsWith(`,${nonChina}`));
            const matchIdx = parsed.rules.indexOf(`MATCH,${fallback}`);
            expect(nonChinaIdx).toBeGreaterThan(-1);
            expect(matchIdx).toBeGreaterThan(nonChinaIdx);
            for (const { matcher } of expectedMatches) {
                const idx = parsed.rules.indexOf(`${matcher},${financial}`);
                expect(idx).toBeGreaterThan(-1);
                expect(idx).toBeLessThan(nonChinaIdx);
            }
            return;
        }

        const expectedLine = route === 'surge'
            ? (matcher) => `${matcher},${financial}`
            : (matcher) => `ruleset=${financial},[]${matcher}`;
        const nonChinaMarker = route === 'surge' ? `,${nonChina}` : `ruleset=${nonChina},`;
        const nonChinaPos = text.indexOf(nonChinaMarker);
        expect(nonChinaPos).toBeGreaterThan(-1);
        for (const { matcher } of expectedMatches) {
            const pos = text.indexOf(expectedLine(matcher));
            expect(pos).toBeGreaterThan(-1);
            expect(pos).toBeLessThan(nonChinaPos);
        }
    });

    it.each(['clash', 'singbox', 'surge', 'subconverter'])('orders Youtube, Google, Meta, X Corp, OpenAI, and Anthropic ahead of AI Services and deduplicates Social Media in /%s', async (route) => {
        const app = createApp();
        const params = new URLSearchParams({ config: node, selectedRules: 'balanced', lang: 'en-US' });
        const response = await app.request(`/${route}?${params}`);
        expect(response.status).toBe(200);
        const text = await response.text();

        const youtube = t('outboundNames.Youtube');
        const google = t('outboundNames.Google');
        const meta = t('outboundNames.Meta');
        const xCorp = t('outboundNames.X Corp');
        const openai = t('outboundNames.OpenAI');
        const anthropic = t('outboundNames.Anthropic');
        expect(meta).toBe('Ⓜ️ Meta Services');
        expect(xCorp).toBe('🐦 X / Grok');
        expect(openai).toBe('💬 OpenAI');
        expect(anthropic).toBe('🔆 Anthropic');
        expect(youtube).toBe('▶️ YouTube');
        expect(t('outboundNames.Github')).toBe('🐙 GitHub');
        expect(t('outboundNames.Location:CN')).toBe('🏡 China Services');
        expect(t('outboundNames.Manual Switch')).toBe('👉 Manual Switch');
        const ai = t('outboundNames.AI Services');
        const social = t('outboundNames.Social Media');
        const nonChina = t('outboundNames.Non-China');
        const metaDomains = ['ecto1usercontent.com', 'willow606.com', 'meta-agents-apps.workers.dev'];
        const xCorpDomains = ['grokusercontent.com', 'grok-sandbox.com', 'groktpcontent.com', 'grok.me', 'spacexsi.com'];

        const aiOnlyResponse = await app.request(`/${route}?${new URLSearchParams({ config: node, selectedRules: '["AI Services"]', lang: 'en-US' })}`);
        expect(aiOnlyResponse.status).toBe(200);
        const aiOnlyText = await aiOnlyResponse.text();
        expect(aiOnlyText).not.toContain(openai);
        expect(aiOnlyText).not.toContain(anthropic);

        if (route === 'singbox') {
            const { route: aiOnlyRouting } = JSON.parse(aiOnlyText);
            const aiOnlyTags = aiOnlyRouting.rule_set.map(item => item.tag);
            expect(aiOnlyTags).toContain('category-ai-!cn');
            expect(aiOnlyTags).not.toContain('openai');
            expect(aiOnlyTags).not.toContain('anthropic');
            expect(aiOnlyRouting.rules).toContainEqual({ rule_set: ['category-ai-!cn'], outbound: ai });
            expect(aiOnlyRouting.rules.some(rule => Array.isArray(rule.rule_set) && (rule.rule_set.includes('openai') || rule.rule_set.includes('anthropic')))).toBe(false);

            const { route: routing } = JSON.parse(text);
            const ruleSetTags = routing.rule_set.map(item => item.tag);
            expect(ruleSetTags).toEqual(expect.arrayContaining(['youtube', 'google', 'meta', 'x', 'openai', 'anthropic', 'category-ai-!cn', 'tiktok', 'linkedin']));
            for (const removed of ['facebook', 'instagram', 'twitter']) {
                expect(ruleSetTags).not.toContain(removed);
            }

            const ruleSetIndex = (tag, outbound) => routing.rules.findIndex(
                rule => Array.isArray(rule.rule_set) && rule.rule_set.includes(tag) && rule.outbound === outbound
            );
            const ytIdx = ruleSetIndex('youtube', youtube);
            const googleIdx = ruleSetIndex('google', google);
            const metaIdx = ruleSetIndex('meta', meta);
            const xIdx = ruleSetIndex('x', xCorp);
            const openaiIdx = ruleSetIndex('openai', openai);
            const anthropicIdx = ruleSetIndex('anthropic', anthropic);
            const aiIdx = ruleSetIndex('category-ai-!cn', ai);
            const socialIdx = ruleSetIndex('tiktok', social);
            const nonChinaIdx = ruleSetIndex('geolocation-!cn', nonChina);

            expect(ytIdx).toBeGreaterThan(-1);
            expect(googleIdx).toBeGreaterThan(ytIdx);
            expect(metaIdx).toBeGreaterThan(googleIdx);
            expect(xIdx).toBeGreaterThan(metaIdx);
            expect(openaiIdx).toBeGreaterThan(xIdx);
            expect(anthropicIdx).toBeGreaterThan(openaiIdx);
            expect(aiIdx).toBeGreaterThan(anthropicIdx);
            expect(socialIdx).toBeGreaterThan(aiIdx);
            expect(nonChinaIdx).toBeGreaterThan(socialIdx);

            const metaInlineIdx = routing.rules.findIndex(
                rule => rule.outbound === meta && Array.isArray(rule.domain_suffix) && metaDomains.every(d => rule.domain_suffix.includes(d))
            );
            const xInlineIdx = routing.rules.findIndex(
                rule => rule.outbound === xCorp && Array.isArray(rule.domain_suffix) && xCorpDomains.every(d => rule.domain_suffix.includes(d))
            );
            expect(metaInlineIdx).toBeGreaterThan(-1);
            expect(metaInlineIdx).toBeLessThan(aiIdx);
            expect(xInlineIdx).toBeGreaterThan(-1);
            expect(xInlineIdx).toBeLessThan(aiIdx);
            return;
        }

        if (route === 'clash') {
            const aiOnlyParsed = yaml.load(aiOnlyText);
            expect(aiOnlyParsed['rule-providers']).toHaveProperty('category-ai-!cn');
            expect(aiOnlyParsed['rule-providers']).not.toHaveProperty('openai');
            expect(aiOnlyParsed['rule-providers']).not.toHaveProperty('anthropic');
            expect(aiOnlyParsed.rules).toContain(`RULE-SET,category-ai-!cn,${ai}`);
            expect(aiOnlyParsed.rules.some(rule => rule.startsWith('RULE-SET,openai,') || rule.startsWith('RULE-SET,anthropic,'))).toBe(false);

            const parsed = yaml.load(text);
            expect(Object.keys(parsed['rule-providers'])).toEqual(expect.arrayContaining(['youtube', 'google', 'meta', 'x', 'openai', 'anthropic', 'category-ai-!cn', 'tiktok', 'linkedin']));
            for (const removed of ['facebook', 'instagram', 'twitter']) {
                expect(parsed['rule-providers']).not.toHaveProperty(removed);
            }

            const ytIdx = parsed.rules.indexOf(`RULE-SET,youtube,${youtube}`);
            const googleIdx = parsed.rules.indexOf(`RULE-SET,google,${google}`);
            const metaIdx = parsed.rules.indexOf(`RULE-SET,meta,${meta}`);
            const xIdx = parsed.rules.indexOf(`RULE-SET,x,${xCorp}`);
            const openaiIdx = parsed.rules.indexOf(`RULE-SET,openai,${openai}`);
            const anthropicIdx = parsed.rules.indexOf(`RULE-SET,anthropic,${anthropic}`);
            const aiIdx = parsed.rules.indexOf(`RULE-SET,category-ai-!cn,${ai}`);
            const socialIdx = parsed.rules.indexOf(`RULE-SET,tiktok,${social}`);
            const nonChinaIdx = parsed.rules.indexOf(`RULE-SET,geolocation-!cn,${nonChina}`);

            expect(ytIdx).toBeGreaterThan(-1);
            expect(googleIdx).toBeGreaterThan(ytIdx);
            expect(metaIdx).toBeGreaterThan(googleIdx);
            expect(xIdx).toBeGreaterThan(metaIdx);
            expect(openaiIdx).toBeGreaterThan(xIdx);
            expect(anthropicIdx).toBeGreaterThan(openaiIdx);
            expect(aiIdx).toBeGreaterThan(anthropicIdx);
            expect(socialIdx).toBeGreaterThan(aiIdx);
            expect(nonChinaIdx).toBeGreaterThan(socialIdx);

            for (const domain of metaDomains) {
                const idx = parsed.rules.indexOf(`DOMAIN-SUFFIX,${domain},${meta}`);
                expect(idx).toBeGreaterThan(-1);
                expect(idx).toBeLessThan(aiIdx);
            }
            for (const domain of xCorpDomains) {
                const idx = parsed.rules.indexOf(`DOMAIN-SUFFIX,${domain},${xCorp}`);
                expect(idx).toBeGreaterThan(-1);
                expect(idx).toBeLessThan(aiIdx);
            }
            return;
        }

        const lines = text.split(/\r?\n/);
        const aiOnlyLines = aiOnlyText.split(/\r?\n/);
        const findRuleIndexIn = (sourceLines, site, group) => route === 'surge'
            ? sourceLines.findIndex(line => line.startsWith('RULE-SET,') && line.endsWith(`/geosite/${site}.conf,${group}`))
            : sourceLines.indexOf(`ruleset=${group},[]GEOSITE,${site}`);
        const findRuleIndex = (site, group) => findRuleIndexIn(lines, site, group);
        const findSuffixIndex = route === 'surge'
            ? (domain, group) => lines.indexOf(`DOMAIN-SUFFIX,${domain},${group}`)
            : (domain, group) => lines.indexOf(`ruleset=${group},[]DOMAIN-SUFFIX,${domain}`);

        expect(findRuleIndexIn(aiOnlyLines, 'category-ai-!cn', ai)).toBeGreaterThan(-1);
        expect(aiOnlyLines.some(line => /\/geosite\/(?:openai|anthropic)\.conf,|GEOSITE,(?:openai|anthropic)$/.test(line))).toBe(false);

        for (const removed of ['facebook', 'instagram', 'twitter']) {
            expect(findRuleIndex(removed, social)).toBe(-1);
        }

        const ytPos = findRuleIndex('youtube', youtube);
        const googlePos = findRuleIndex('google', google);
        const metaPos = findRuleIndex('meta', meta);
        const xPos = findRuleIndex('x', xCorp);
        const openaiPos = findRuleIndex('openai', openai);
        const anthropicPos = findRuleIndex('anthropic', anthropic);
        const aiPos = findRuleIndex('category-ai-!cn', ai);
        const socialPos = findRuleIndex('tiktok', social);
        const nonChinaPos = findRuleIndex('geolocation-!cn', nonChina);

        expect(ytPos).toBeGreaterThan(-1);
        expect(googlePos).toBeGreaterThan(ytPos);
        expect(metaPos).toBeGreaterThan(googlePos);
        expect(xPos).toBeGreaterThan(metaPos);
        expect(openaiPos).toBeGreaterThan(xPos);
        expect(anthropicPos).toBeGreaterThan(openaiPos);
        expect(aiPos).toBeGreaterThan(anthropicPos);
        expect(socialPos).toBeGreaterThan(aiPos);
        expect(nonChinaPos).toBeGreaterThan(socialPos);

        for (const domain of metaDomains) {
            const pos = findSuffixIndex(domain, meta);
            expect(pos).toBeGreaterThan(-1);
            expect(pos).toBeLessThan(aiPos);
        }
        for (const domain of xCorpDomains) {
            const pos = findSuffixIndex(domain, xCorp);
            expect(pos).toBeGreaterThan(-1);
            expect(pos).toBeLessThan(aiPos);
        }
    });
});

describe('form state', () => {
    it('defaults to the balanced rule preset on initial load', () => {
        const { form } = setupForm();
        expect(form.selectedPredefinedRule).toBe('balanced');
        expect(form.selectedRules).toEqual(PREDEFINED_RULE_SETS.balanced);
    });

    it('ignores an older resolve response while a newer resolve is pending', async () => {
        const { form } = setupForm();
        const oldResponse = Promise.withResolvers();
        const newResponse = Promise.withResolvers();
        vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(oldResponse.promise).mockReturnValueOnce(newResponse.promise));

        form.input = `${origin}/s/old`;
        const oldParse = form.tryParseSubscriptionUrl(form.input);
        form.input = `${origin}/s/new`;
        const newParse = form.tryParseSubscriptionUrl(form.input);
        oldResponse.resolve(Response.json({ originalUrl: subscription({ ua: 'old' }) }));
        await oldParse;
        expect(form.input).toBe(`${origin}/s/new`);
        expect(form.parsingUrl).toBe(true);
        newResponse.resolve(Response.json({ originalUrl: subscription({ ua: 'new' }) }));
        await newParse;
        expect(form.input).toBe(node);
        expect(form.customUA).toBe('new');
        expect(form.parsingUrl).toBe(false);
    });

    it.each(['submitForm', 'clearAll'])('discards a stale resolve body that arrives after %s', async (action) => {
        const { form } = setupForm();
        const body = Promise.withResolvers();
        const json = vi.fn(() => body.promise);
        vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json })));
        form.input = `${origin}/c/old`;
        const resolving = form.tryParseSubscriptionUrl(form.input);
        await Promise.resolve();
        expect(json).toHaveBeenCalledOnce();
        if (action === 'submitForm') form.input = node;
        await form[action]();
        body.resolve({ originalUrl: subscription({ ua: 'old' }) });
        await resolving;
        expect(form.input).toBe(action === 'submitForm' ? node : '');
        expect(form.customUA).toBe('');
        expect(form.parsingUrl).toBe(false);
    });

    it('reuses an in-flight resolve when Convert is clicked on the same pasted short link', async () => {
        const { form } = setupForm();
        const body = Promise.withResolvers();
        const fetchMock = vi.fn(async () => ({ ok: true, json: () => body.promise }));
        vi.stubGlobal('fetch', fetchMock);
        form.input = `${origin}/c/pending`;
        const resolving = form.tryParseSubscriptionUrl(form.input);
        const submitting = form.submitForm();
        body.resolve({ originalUrl: subscription({ ua: 'restored' }) });
        await Promise.all([resolving, submitting]);
        expect(fetchMock).toHaveBeenCalledOnce();
        expect(form.input).toBe(node);
        expect(form.customUA).toBe('restored');
        expect(new URL(form.generatedLinks.clash).searchParams.get('config')).toBe(node);
        expect(new URL(form.generatedLinks.clash).searchParams.get('ua')).toBe('restored');
    });

    it('keeps current shortened links when an earlier request finishes last', async () => {
        const { form } = setupForm();
        const oldResponse = Promise.withResolvers();
        const newResponse = Promise.withResolvers();
        vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(oldResponse.promise).mockReturnValueOnce(newResponse.promise));
        form.input = node;
        await form.submitForm();
        const oldRequest = form.shortenLinks();
        form.input = 'proxies: []';
        await form.submitForm();
        const newRequest = form.shortenLinks();
        newResponse.resolve(new Response('new-code'));
        await newRequest;
        oldResponse.resolve(new Response('old-code'));
        await oldRequest;
        expect(form.generatedLinks).not.toHaveProperty('xray');
        expect(form.shortenedLinks).toEqual({ singbox: `${origin}/b/new-code`, clash: `${origin}/c/new-code`, surge: `${origin}/s/new-code` });
        expect(form.shortening).toBe(false);
    });

    it('discards an in-flight shorten response when the input is cleared', async () => {
        const { form } = setupForm();
        const response = Promise.withResolvers();
        vi.stubGlobal('fetch', vi.fn(() => response.promise));
        form.input = node;
        await form.submitForm();
        const shortening = form.shortenLinks();
        form.clearAll();
        const text = vi.fn(async () => 'old-code');
        response.resolve({ ok: true, text });
        await shortening;
        expect(text).not.toHaveBeenCalled();
        expect(form).toMatchObject({ input: '', generatedLinks: null, shortenedLinks: null, shortening: false });
    });

    it('restores subscription options while keeping the local base config draft', async () => {
        const draft = { configEditor: '[General]\nloglevel = notify', configType: 'surge' };
        const { form, editor, window } = setupForm({ path: '/?configId=surge_old', draft });
        form.populateFormFromUrl(subscription({
            selectedRules: 'comprehensive', customRules: JSON.stringify(customRules), ua: 'Old UA',
            configId: 'surge_saved', group_by_country: 'true', include_auto_select: 'true', external_controller: 'example.com:9090',
            external_ui_download_url: 'https://example.com/ui.zip'
        }));
        expect(form.selectedPredefinedRule).toBe('comprehensive');
        expect(form.selectedRules).toEqual(PREDEFINED_RULE_SETS.comprehensive);
        expect(editor).toMatchObject({ mode: 'json', rules: customRules });
        expect(form).toMatchObject({ showAdvanced: true, currentConfigId: 'surge_saved', enableClashUI: true });
        expect(window.location.searchParams.get('configId')).toBe('surge_saved');
        form.configValidationState = 'success';

        form.input = subscription().href;
        expect(await form.tryParseSubscriptionUrl(form.input)).toBe('populated');
        expect(form).toMatchObject({
            selectedPredefinedRule: 'balanced', selectedRules: PREDEFINED_RULE_SETS.balanced, customRules: [], customUA: '',
            currentConfigId: '', groupByCountry: false, includeAutoSelect: false, enableClashUI: false,
            externalController: '', externalUiDownloadUrl: '', showAdvanced: false, ...draft, configValidationState: 'success'
        });
        expect(localStorage.setItem.mock.calls.map(([key]) => key)).not.toContain('configEditor');
        expect(localStorage.setItem.mock.calls.map(([key]) => key)).not.toContain('configType');
        expect(localStorage.removeItem).not.toHaveBeenCalled();
        expect(window.location.searchParams.has('configId')).toBe(false);
        expect(editor).toMatchObject({ mode: 'form', rules: [], jsonError: null, jsonValid: false });

        form.populateFormFromUrl(subscription({ selectedRules: '[]', customRules: '[]' }));
        expect(form).toMatchObject({ selectedPredefinedRule: 'custom', selectedRules: [], showAdvanced: true });
        await form.submitForm();
        expect(new URL(form.generatedLinks.clash).searchParams.get('selectedRules')).toBe('[]');
        expect(new URL(form.getSubconverterUrl()).searchParams.get('selectedRules')).toBe('[]');
        form.populateFormFromUrl(subscription({ selectedRules: 'unknown', customRules: '{}' }));
        expect(form).toMatchObject({ selectedPredefinedRule: 'balanced', showAdvanced: false, customRules: [] });
    });

    it('updates previews and copies on edits, and blocks invalid JSON until it is corrected or cleared', async () => {
        const { form, editor, watches } = setupForm();
        form.input = node;
        const writeText = vi.fn(async () => {});
        vi.stubGlobal('navigator', { clipboard: { writeText } });
        const previewRules = () => new URL(form.getSubconverterUrl()).searchParams.get('customRules');

        editor.addRule();
        editor.rules[0].name = 'Local';
        watches.get('rules')();
        expect(JSON.parse(previewRules())[0].name).toBe('Local');
        editor.removeRule(0);
        watches.get('rules')();
        expect(previewRules()).toBeNull();

        editor.setMode('json');
        const edit = (content) => {
            editor.jsonContent = content;
            watches.get('jsonContent')();
        };
        edit(JSON.stringify(customRules));
        expect(JSON.parse(previewRules())).toEqual(customRules);
        form.copySubconverterUrl();
        expect(writeText).toHaveBeenLastCalledWith(form.getSubconverterUrl());
        for (const invalid of ['{', '{}']) {
            edit(invalid);
            expect(editor.jsonError).toBeTruthy();
            expect(editor.jsonValid).toBe(false);
            expect(form.getSubconverterUrl()).toBe('');
            form.copySubconverterUrl();
            expect(writeText).toHaveBeenCalledOnce();
            await form.submitForm();
            expect(alert).toHaveBeenLastCalledWith(t('customRulesInvalid'));
            expect(form.generatedLinks).toBeNull();
        }

        edit(' \n ');
        expect(editor).toMatchObject({ rules: [], jsonError: null, jsonValid: false });
        expect(previewRules()).toBeNull();
        await form.submitForm();
        expect(new URL(form.generatedLinks.clash).searchParams.get('customRules')).toBe('[]');
        edit(JSON.stringify(customRules));
        await form.submitForm();
        expect(JSON.parse(new URL(form.generatedLinks.clash).searchParams.get('customRules'))).toEqual(customRules);
    });

    it.each([undefined, 'zh-CN', 'en-US'])('pins language %s for protocol links and Subconverter', async (lang) => {
        const { form } = setupForm({ lang });
        form.input = node;
        await form.submitForm();
        const links = [...Object.values(form.generatedLinks), form.getSubconverterUrl()];
        expect(links).toHaveLength(5);
        for (const link of links) expect(new URL(link).searchParams.getAll('lang')).toEqual([lang || 'zh-CN']);
    });

    it.each(['proxies: []', 'proxy-providers: {}', '{"outbounds":[]}', '{"inbounds":[]}', '{"route":{}}', surgeIni, '[Proxy]\nTest = direct'])('shortens structured input %j without Xray', async (input) => {
        const { form } = setupForm();
        const app = createApp({ kv: new MemoryKVAdapter() });
        const fetch = vi.fn((url, options) => app.request(url, options));
        vi.stubGlobal('fetch', fetch);
        form.input = input;
        await form.submitForm();
        expect(Object.keys(form.generatedLinks)).toEqual(['singbox', 'clash', 'surge']);
        await form.shortenLinks();
        expect(Object.keys(form.shortenedLinks)).toEqual(['singbox', 'clash', 'surge']);
        expect(JSON.parse(fetch.mock.calls[0][1].body).url).toBe(form.generatedLinks.singbox);
        const response = await app.request(`${origin}/resolve?${new URLSearchParams({ url: form.shortenedLinks.clash })}`);
        expect(response.status).toBe(200);
        expect(new URL((await response.json()).originalUrl).searchParams.get('config')).toBe(input);
    });

    it.each([`${node}\n${node}`, 'https://example.com/clash?token=test'])('keeps Xray for ordinary input %j', async (input) => {
        const { form } = setupForm();
        expect(form.isSubscriptionUrl(input)).toBe(false);
        form.input = input;
        await form.submitForm();
        expect(form.generatedLinks.xray).toContain('/xray?');
    });

    it.each([
        Buffer.from('proxies:\n  - name: HK\n    type: ss\n    server: hk.example\n    port: 443\n    cipher: aes-128-gcm\n    password: p').toString('base64'),
        Buffer.from('{"outbounds":[{"type":"shadowsocks","tag":"HK"}]}').toString('base64'),
        Buffer.from(surgeIni).toString('base64')
    ])('hides Xray for Base64-encoded structured config', async (encoded) => {
        const { form } = setupForm();
        form.input = encoded;
        await form.submitForm();
        expect(Object.keys(form.generatedLinks)).toEqual(['singbox', 'clash', 'surge']);
    });

    it('resolves a pasted short link before generating links when Convert is clicked during debounce', async () => {
        const { form } = setupForm();
        const shortUrl = `${origin}/c/fast-code`;
        const resolvedUrl = `${origin}/clash?${new URLSearchParams({ config: node, group_by_country: 'true', selectedRules: 'minimal' })}`;
        vi.stubGlobal('fetch', vi.fn(async (url) => {
            expect(url).toBe(`/resolve?url=${encodeURIComponent(shortUrl)}`);
            return new Response(JSON.stringify({ originalUrl: resolvedUrl }), { headers: { 'Content-Type': 'application/json' } });
        }));
        form.input = shortUrl;
        form.handleInputChange(shortUrl);
        await form.submitForm();
        expect(form.input).toBe(node);
        expect(form.groupByCountry).toBe(true);
        expect(new URL(form.generatedLinks.clash).searchParams.get('config')).toBe(node);
        expect(new URL(form.generatedLinks.clash).searchParams.get('group_by_country')).toBe('true');
        expect(form.generatedLinks.xray).toContain('/xray?');
    });

    it('completes a pending base config save after a pasted URL clears the old configId', async () => {
        const draft = { configType: 'singbox', configEditor: '{"log":{"level":"info"}}' };
        const { form, window } = setupForm({ path: '/?configId=clash_old', draft });
        const save = Promise.withResolvers();
        vi.stubGlobal('fetch', vi.fn(() => save.promise));
        const pendingSave = form.saveBaseConfig();
        form.customShortCode = 'occupied-code';

        form.input = subscription().href;
        expect(await form.tryParseSubscriptionUrl(form.input)).toBe('populated');
        expect(form).toMatchObject({ ...draft, currentConfigId: '', customShortCode: '', savingConfig: true });
        expect(window.location.searchParams.has('configId')).toBe(false);

        save.resolve(new Response('singbox_saved'));
        await pendingSave;
        expect(form).toMatchObject({ ...draft, currentConfigId: 'singbox_saved', savingConfig: false });
        expect(window.location.searchParams.get('configId')).toBe('singbox_saved');
    });

    it.each(['clash_saved', 'clash_imported'])('keeps only current links when a pending save returns %s', async configId => {
        const importedId = 'clash_imported';
        const draft = { configType: 'clash', configEditor: 'mode: global' };
        const { form, window } = setupForm({ path: '/?configId=clash_initial', draft });
        const save = Promise.withResolvers();
        const shorten = Promise.withResolvers();
        vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(save.promise).mockReturnValueOnce(shorten.promise));
        const pendingSave = form.saveBaseConfig();

        form.input = subscription({ configId: importedId }).href;
        await form.submitForm();
        expect(new URL(form.generatedLinks.clash).searchParams.get('configId')).toBe(importedId);
        const pendingShorten = form.shortenLinks();

        save.resolve(new Response(configId));
        await pendingSave;
        expect(window.location.searchParams.get('configId')).toBe(configId);
        expect(form).toMatchObject({ ...draft, currentConfigId: configId, savingConfig: false });

        shorten.resolve(new Response('short-code'));
        await pendingShorten;
        expect(form.shortening).toBe(false);
        if (configId === importedId) {
            expect(new URL(form.generatedLinks.clash).searchParams.get('configId')).toBe(configId);
            expect(form.shortenedLinks.clash).toBe(`${origin}/c/short-code`);
        } else {
            expect(form.generatedLinks).toBeNull();
            expect(form.shortenedLinks).toBeNull();
            await form.submitForm();
            expect(new URL(form.generatedLinks.clash).searchParams.get('configId')).toBe(configId);
        }
    });

    it('immediately restores the Convert button when input is cleared or changed during an in-flight resolve', async () => {
        const { form } = setupForm();
        const deferred = Promise.withResolvers();
        vi.stubGlobal('fetch', vi.fn(() => deferred.promise));
        form.input = `${origin}/c/slow`;
        const submitting = form.submitForm();
        expect(form.loading).toBe(true);

        form.clearAll();
        expect(form.loading).toBe(false);
        expect(form.parsingUrl).toBe(false);

        form.input = node;
        form.handleInputChange(node);
        await form.submitForm();
        expect(form.loading).toBe(false);
        expect(form.generatedLinks.clash).toContain('/clash?');

        deferred.resolve(new Response('', { status: 404 }));
        await submitting;
        expect(form.loading).toBe(false);
        expect(form.generatedLinks.clash).toContain('/clash?');

        const older = Promise.withResolvers();
        const newer = Promise.withResolvers();
        let calls = 0;
        vi.stubGlobal('fetch', vi.fn(() => (calls++ === 0 ? older.promise : newer.promise)));
        form.input = `${origin}/c/first`;
        const firstSubmit = form.submitForm();
        form.input = `${origin}/c/second`;
        form.handleInputChange(form.input);
        const secondSubmit = form.submitForm();
        expect(form.loading).toBe(true);

        older.resolve(Response.json({ originalUrl: subscription({ ua: 'first' }) }));
        await firstSubmit;
        expect(form.loading).toBe(true);
        expect(form.generatedLinks).toBeNull();

        newer.resolve(Response.json({ originalUrl: subscription({ ua: 'second' }) }));
        await secondSubmit;
        expect(form.loading).toBe(false);
        expect(new URL(form.generatedLinks.clash).searchParams.get('ua')).toBe('second');
    });
});

describe('delivered browser script', () => {
    it('loads the bundle in a fresh global context and saves Surge INI using shared parsing', async () => {
        const window = { APP_TRANSLATIONS: {}, history: { replaceState() {} }, location: new URL(origin) };
        const fetch = vi.fn(async () => new Response('surge_test'));
        runInNewContext(await readFile('public/assets/form.min.js', 'utf8'), { window, fetch, URL, alert() {} });
        const form = window.formData();
        form.configType = 'surge';
        form.configEditor = surgeIni;
        await form.saveBaseConfig();
        expect(form.currentConfigId).toBe('surge_test');
        expect(JSON.parse(JSON.parse(fetch.mock.calls[0][1].body).content)).toEqual(parseSurgeConfigInput(surgeIni).configObject);
    });

    it('escapes data, loads the bundle synchronously and gates copy success on the clipboard Promise', async () => {
        const html = String(Form({ t: key => key === 'confirmClearAll' ? '</script><script>bad' : t(key), lang: 'en-US' }));
        expect(html).toMatch(/<\/script>\s*<script src="\/assets\/form\.min\.js\?v=[0-9a-f]{8}"><\/script>/);
        expect(html).toContain('\\u003c/script>\\u003cscript>bad');
        expect(html).not.toMatch(/formLogicFn\.toString|__name|function customRulesData/);
        expect(html).toMatch(/writeText\([^;]+?\)\.then\(\(\) =&gt; \{ copied =/);
        expect(html).toContain('x-show="generatedLinks?.xray"');
        expect(html).toContain('x-model="subconverterTarget"');
        expect(html).toContain('<option value="clash">Clash</option>');
        expect(html).toContain('<option value="surge">Surge</option>');
        await expect(stat('src/components/SubscribeLinks.jsx')).rejects.toMatchObject({ code: 'ENOENT' });
    });
});
