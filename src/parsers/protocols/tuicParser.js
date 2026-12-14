import { parseServerInfo, parseUrlParams, parseArray, parseBool, parseInsecureParam } from '../../utils.js';
import { InvalidConfigError } from '../../services/errors.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function parseTuic(url) {
    const { addressPart, params, name } = parseUrlParams(url);
    const [userinfo, serverInfo] = addressPart.split('@');
    const { host, port } = parseServerInfo(serverInfo);
    const decodedUserinfo = decodeURIComponent(userinfo ?? '');
    const colonIndex = decodedUserinfo.indexOf(':');
    const uuid = colonIndex >= 0 ? decodedUserinfo.slice(0, colonIndex) : decodedUserinfo;
    const password = colonIndex >= 0 ? decodedUserinfo.slice(colonIndex + 1) : undefined;
    if (!UUID_PATTERN.test(uuid)) {
        throw new InvalidConfigError('Invalid TUIC UUID');
    }
    const tls = {
        enabled: true,
        server_name: params.sni,
        alpn: parseArray(params.alpn),
        insecure: parseInsecureParam(params)
    };

    return {
        tag: name,
        type: 'tuic',
        server: host,
        server_port: port,
        uuid,
        password,
        congestion_control: params['congestion-controller'] ?? params.congestion_control,
        tls,
        flow: params.flow ?? undefined,
        udp_relay_mode: params['udp-relay-mode'] ?? params.udp_relay_mode,
        zero_rtt: parseBool(params['zero-rtt'] ?? params.zero_rtt),
        reduce_rtt: parseBool(params['reduce-rtt'] ?? params.reduce_rtt),
        fast_open: parseBool(params['fast-open'] ?? params.fast_open),
        disable_sni: parseBool(params['disable-sni'] ?? params.disable_sni)
    };
}
