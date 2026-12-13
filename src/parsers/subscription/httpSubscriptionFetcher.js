import { decodeBase64 } from '../../utils.js';
import { parseSubscriptionContent } from './subscriptionContentParser.js';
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
    return detectFormat(content) !== 'unknown' ||
        hasSubscriptionUriLine(content) ||
        isLikelyTomlConfig(content);
}

function decodeUriComponentIfNeeded(text) {
    const trimmed = text.trim();
    if (!trimmed.includes('%')) {
        return trimmed;
    }

    try {
        return decodeURIComponent(trimmed).trim();
    } catch (urlError) {
        console.warn('Failed to URL decode the text:', urlError);
        return trimmed;
    }
}

function normalizeBase64Candidate(text) {
    const compact = text.replace(/\s+/g, '');
    if (!compact || !/^[A-Za-z0-9+/_-]*={0,2}$/.test(compact)) {
        return null;
    }
    if (/=/.test(compact.replace(/={0,2}$/, ''))) {
        return null;
    }

    const withoutPadding = compact.replace(/=+$/, '');
    if (withoutPadding.length % 4 === 1) {
        return null;
    }

    const normalized = withoutPadding.replace(/-/g, '+').replace(/_/g, '/');
    return normalized + '='.repeat((4 - normalized.length % 4) % 4);
}

/**
 * Decode content only when the payload proves it is an encoded subscription.
 * @param {string} text - Raw text content
 * @returns {string} - Decoded content
 */
function decodeContent(text) {
    const urlDecodedText = decodeUriComponentIfNeeded(text);
    if (isPlainSubscriptionContent(urlDecodedText)) {
        return urlDecodedText;
    }

    const base64Candidate = normalizeBase64Candidate(urlDecodedText);
    if (!base64Candidate) {
        return urlDecodedText;
    }

    try {
        const decodedText = decodeUriComponentIfNeeded(decodeBase64(base64Candidate));
        if (isPlainSubscriptionContent(decodedText)) {
            return decodedText;
        }
    } catch (e) {
        return urlDecodedText;
    }

    return urlDecodedText;
}

/**
 * Detect the format of subscription content
 * @param {string} content - Decoded subscription content
 * @returns {'clash'|'singbox'|'surge'|'unknown'} - Detected format
 */
function detectFormat(content) {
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

    // A provider must contain actual nodes, not merely a matching word in an error page.
    try {
        const parsed = yaml.load(trimmed);
        if (Array.isArray(parsed?.proxies) && parsed.proxies.length > 0) return 'clash';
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
        const decodedText = decodeContent(text);

        return parseSubscriptionContent(decodedText);
    } catch (error) {
        console.error('Error fetching or parsing HTTP(S) content:', error);
        return null;
    }
}

/**
 * Fetch subscription content and detect its format without parsing
 * @param {string} url - The subscription URL to fetch
 * @param {string} userAgent - Optional User-Agent header
 * @returns {Promise<{content: string, format: 'clash'|'singbox'|'surge'|'unknown', url: string, subscriptionUserinfo?: string}|null>}
 */
export async function fetchSubscriptionWithFormat(url, userAgent) {
    try {
        const headers = userAgent ? { 'User-Agent': userAgent } : undefined;
        const { text, response } = await fetchSubscriptionText(url, { headers });
        const content = decodeContent(text);
        const format = detectFormat(content);

        const subscriptionUserinfo = response.headers.get('subscription-userinfo') || undefined;

        return { content, format, url, subscriptionUserinfo };
    } catch (error) {
        console.error('Error fetching subscription:', error);
        return null;
    }
}
