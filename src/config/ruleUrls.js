/**
 * Rule Set Base URLs
 * Contains base URLs for different rule set providers
 */

// GitHub release assets and jsDelivr's Cloudflare-fronted testingcf host both
// come and go for mainland clients, while the reachability of a mirror prefix
// does not depend on which upstream CDN edge answers. One mirror policy covers
// rule sets, GeoData, and the optional dashboard download.
export const GH_PROXY_PREFIX = 'https://gh-proxy.com/';

export const META_RULES_RELEASE_BASE_URL = `${GH_PROXY_PREFIX}https://github.com/MetaCubeX/meta-rules-dat/raw/release/`;

export const SITE_RULE_SET_BASE_URL = `${GH_PROXY_PREFIX}https://github.com/MetaCubeX/meta-rules-dat/raw/refs/heads/sing/geo/geosite/`;
export const IP_RULE_SET_BASE_URL = `${GH_PROXY_PREFIX}https://github.com/MetaCubeX/meta-rules-dat/raw/refs/heads/sing/geo/geoip/`;
export const CLASH_SITE_RULE_SET_BASE_URL = `${GH_PROXY_PREFIX}https://github.com/MetaCubeX/meta-rules-dat/raw/refs/heads/meta/geo/geosite/`;
export const CLASH_IP_RULE_SET_BASE_URL = `${GH_PROXY_PREFIX}https://github.com/MetaCubeX/meta-rules-dat/raw/refs/heads/meta/geo/geoip/`;
// The Surge lists come from Loyalsoldier/v2ray-rules-dat, so the cn domain list differs slightly from MetaCubeX's.
export const SURGE_SITE_RULE_SET_BASEURL = `${GH_PROXY_PREFIX}https://github.com/NSZA156/surge-geox-rules/raw/refs/heads/release/geo/geosite/`;
export const SURGE_IP_RULE_SET_BASEURL = `${GH_PROXY_PREFIX}https://github.com/NSZA156/surge-geox-rules/raw/refs/heads/release/geo/geoip/`;

export const DEFAULT_UI_DOWNLOAD_URL = `${GH_PROXY_PREFIX}https://github.com/Zephyruso/zashboard/archive/refs/heads/gh-pages.zip`;
