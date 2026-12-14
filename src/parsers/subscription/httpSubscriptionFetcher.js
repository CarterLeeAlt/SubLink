import { tryDecodeBase64 } from '../../utils.js';
import { hasClashProxyProviders, parseSubscriptionContent } from './subscriptionContentParser.js';
import yaml from 'js-yaml';
import { InvalidConfigError, InvalidPayloadError } from '../../services/errors.js';

const SUBSCRIPTION_URI_PATTERN = /^(ss|vmess|vless|hysteria|hysteria2|hy2|trojan|tuic|anytls|http|https):\/\//i;
const BLOCKED_HOSTNAME_SUFFIX = /(^|\.)(localhost|local|internal|home\.arpa|metadata\.goog|instance-data)$/;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function ipv4Number(address) {
    return address.split('.').reduce((value, octet) => value * 256 + Number(octet), 0);
}

const BLOCKED_IPV4_RANGES = [
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
    ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
    ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
    ['224.0.0.0', 4], ['240.0.0.0', 4]
].map(([address, prefixLength]) => {
    const shift = 32 - prefixLength;
    return [ipv4Number(address) >>> shift, shift];
});

function isBlockedIpv4(address) {
    return BLOCKED_IPV4_RANGES.some(([prefix, shift]) => (address >>> shift) === prefix);
}

function isBlockedIpv6(hostname) {
    // URL normalizes IPv4-mapped literals to hex and compresses zero groups.
    const address = hostname.slice(1, -1);
    const [head, tail] = address.split('::');
    const groups = head ? head.split(':') : [];
    if (tail !== undefined) {
        const end = tail ? tail.split(':') : [];
        groups.push(...Array(8 - groups.length - end.length).fill('0'), ...end);
    }
    const words = groups.map(group => Number.parseInt(group, 16));
    if (words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff) {
        return isBlockedIpv4(words[6] * 65536 + words[7]);
    }

    return (words[0] & 0xe000) !== 0x2000 ||
        (words[0] === 0x2001 && words[1] === 0x0db8) ||
        (words[0] === 0x3fff && words[1] < 0x1000);
}

export function assertSafeSubscriptionUrl(rawUrl, baseUrl) {
    let url;
    try {
        url = new URL(rawUrl, baseUrl);
    } catch {
        throw new InvalidPayloadError('Invalid subscription URL');
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        throw new InvalidPayloadError('Subscription URL must use HTTP or HTTPS');
    }

    const hostname = url.hostname.replace(/\.$/, '');
    const isIpv6 = hostname.startsWith('[');
    if ((!isIpv6 && !hostname.includes('.')) || BLOCKED_HOSTNAME_SUFFIX.test(hostname) ||
        (/^\d+(?:\.\d+){3}$/.test(hostname) && isBlockedIpv4(ipv4Number(hostname))) ||
        (isIpv6 && isBlockedIpv6(hostname))) {
        throw new InvalidPayloadError('Subscription URL must use a public host');
    }
    return url;
}

function cancelSubscriptionBody(body) {
    // A discarded upstream stream must not delay a redirect or an error response.
    if (body) void body.cancel().catch(() => {});
}

async function readSubscriptionText(response, maxBytes, signal) {
    const tooLarge = () => new InvalidConfigError(`Subscription response exceeds ${maxBytes} bytes`);
    if (Number(response.headers.get('content-length')) > maxBytes) {
        cancelSubscriptionBody(response.body);
        throw tooLarge();
    }
    if (!response.body) {
        const text = await response.text();
        if (new TextEncoder().encode(text).byteLength > maxBytes) throw tooLarge();
        return text;
    }

    const reader = response.body.getReader();
    const cancelRead = () => cancelSubscriptionBody(reader);
    signal.addEventListener('abort', cancelRead, { once: true });
    try {
        const decoder = new TextDecoder();
        let text = '';
        let bytes = 0;
        while (true) {
            const { value, done } = await reader.read();
            if (done) return text + decoder.decode();
            bytes += value.byteLength;
            if (bytes > maxBytes) throw tooLarge();
            text += decoder.decode(value, { stream: true });
        }
    } catch (error) {
        if (!signal.aborted) cancelRead();
        throw error;
    } finally {
        signal.removeEventListener('abort', cancelRead);
        reader.releaseLock();
    }
}

async function fetchSubscriptionResponse(currentUrl, headers, signal, maxBytes, maxRedirects) {
    for (let redirects = 0; ; redirects++) {
        const response = await fetch(currentUrl.href, { method: 'GET', headers, redirect: 'manual', signal });
        if (signal.aborted) {
            cancelSubscriptionBody(response.body);
            throw signal.reason;
        }
        if (REDIRECT_STATUSES.has(response.status)) {
            cancelSubscriptionBody(response.body);
            const location = response.headers.get('location');
            if (!location) throw new InvalidConfigError('Subscription redirect is missing a location');
            if (redirects >= maxRedirects) throw new InvalidConfigError('Too many subscription redirects');
            currentUrl = assertSafeSubscriptionUrl(location, currentUrl);
            continue;
        }
        if (!response.ok) {
            cancelSubscriptionBody(response.body);
            throw new InvalidConfigError(`Subscription server returned HTTP ${response.status}`);
        }

        const text = await readSubscriptionText(response, maxBytes, signal);
        return { text, response, finalUrl: currentUrl.href };
    }
}

export async function fetchSubscriptionText(url, { headers, timeoutMs = 15000, maxBytes = 5 * 1024 * 1024, maxRedirects = 5 } = {}) {
    const initialUrl = assertSafeSubscriptionUrl(url);
    const controller = new AbortController();
    let timer;
    const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => {
            const error = new InvalidConfigError('Subscription request timed out');
            reject(error);
            controller.abort(error);
        }, timeoutMs);
    });

    try {
        return await Promise.race([
            timeout,
            fetchSubscriptionResponse(initialUrl, headers, controller.signal, maxBytes, maxRedirects)
        ]);
    } finally {
        clearTimeout(timer);
    }
}

function hasSubscriptionUriLine(content) {
    return content
        .split(/\r?\n/)
        .map(line => line.trim())
        .filter(Boolean)
        .some(line => SUBSCRIPTION_URI_PATTERN.test(line));
}

function isLikelyTomlConfig(content) {
    return /^\s*\[[^\]]+\]\s*$/m.test(content) && /^\s*[A-Za-z0-9_.-]+\s*=/.test(content);
}

function isPlainSubscriptionContent(content) {
    if (!content || typeof content !== 'string') {
        return false;
    }
    return hasSubscriptionUriLine(content) || isLikelyTomlConfig(content) || detectFormat(content) !== 'unknown';
}

function decodeOuterUriComponent(text) {
    if (!text.includes('%')) return undefined;
    let decoded;
    try {
        decoded = decodeURIComponent(text).trim();
    } catch (error) {
        if (!(error instanceof URIError)) throw error;
        return undefined;
    }
    return isPlainSubscriptionContent(decoded) ? decoded : undefined;
}

function decodeContent(text) {
    const content = text.trim();
    // A plain subscription may still contain escaped credentials or transport parameters.
    if (isPlainSubscriptionContent(content)) return { content, wasEncoded: false };

    const decoded = tryDecodeBase64(content)?.trim();
    const unwrapped = decoded && (isPlainSubscriptionContent(decoded) ? decoded : decodeOuterUriComponent(decoded));
    const wrappedContent = unwrapped || decodeOuterUriComponent(content);
    return wrappedContent ? { content: wrappedContent, wasEncoded: true } : { content, wasEncoded: false };
}

function needsRealityMlkemDefault(options) {
    return options != null && options['support-x25519mlkem768'] == null;
}

/**
 * Detect the format of subscription content
 * @param {string} content - Decoded subscription content
 * @returns {'clash'|'clash-inline'|'singbox'|'surge'|'unknown'} - Detected format
 */
function detectFormat(content, { wasEncoded = false } = {}) {
    const trimmed = content.trim();

    // Try JSON (Sing-Box format)
    if (trimmed.startsWith('{')) {
        try {
            const parsed = JSON.parse(trimmed);
            if (parsed.outbounds || parsed.inbounds || parsed.route) {
                return 'singbox';
            }
        } catch {
            // Not valid JSON
        }
    }

    try {
        const parsed = yaml.load(trimmed);
        if (Array.isArray(parsed?.proxies) && parsed.proxies.length > 0) {
            // A remote provider bypasses configuration overrides and node normalization.
            const needsInline = wasEncoded || !Object.keys(parsed).every(key => key === 'proxies') ||
                parsed.proxies.some(node => (node != null && Object.hasOwn(node, 'dialer-proxy')) ||
                    needsRealityMlkemDefault(node?.['reality-opts']) ||
                    needsRealityMlkemDefault(node?.['xhttp-opts']?.['download-settings']?.['reality-opts']));
            return needsInline ? 'clash-inline' : 'clash';
        }
        if (hasClashProxyProviders(parsed)) return 'clash-inline';
    } catch { /* Other supported content types are checked below. */ }

    if (/\[(General|Proxy|Rule|Proxy Group)\]/i.test(trimmed)) {
        return 'surge';
    }

    return 'unknown';
}

/**
 * Fetch subscription content from a URL and parse it
 * @param {string} url - The subscription URL to fetch
 * @param {string} userAgent - Optional User-Agent header
 * @returns {Promise<object|string[]|null>} - Parsed subscription content
 */
export async function fetchSubscription(url, userAgent) {
    try {
        const headers = userAgent ? { 'User-Agent': userAgent } : undefined;
        const { text } = await fetchSubscriptionText(url, { headers });
        const { content } = decodeContent(text);
        return parseSubscriptionContent(content);
    } catch (error) {
        console.error('Error fetching or parsing HTTP(S) content:', error);
        return null;
    }
}

/**
 * Fetch subscription content and detect its format without parsing
 * @param {string} url - The subscription URL to fetch
 * @param {string} userAgent - Optional User-Agent header
 * @returns {Promise<{content: string, format: 'clash'|'clash-inline'|'singbox'|'surge'|'unknown', url: string, subscriptionUserinfo?: string}|null>}
 */
export async function fetchSubscriptionWithFormat(url, userAgent) {
    try {
        const headers = userAgent ? { 'User-Agent': userAgent } : undefined;
        const { text, response } = await fetchSubscriptionText(url, { headers });
        const { content, wasEncoded } = decodeContent(text);
        const format = detectFormat(content, { wasEncoded });

        const subscriptionUserinfo = response.headers.get('subscription-userinfo') || undefined;

        return { content, format, url, subscriptionUserinfo };
    } catch (error) {
        console.error('Error fetching subscription:', error);
        return null;
    }
}
