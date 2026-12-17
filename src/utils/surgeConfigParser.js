function* unquotedIndices(value) {
    let quoted = false;
    for (let index = 0; index < value.length; index++) {
        const character = value[index];
        if (quoted && character === '\\' && /["\\]/.test(value[index + 1] ?? '')) {
            index++;
        } else if (character === '"') {
            quoted = !quoted;
        } else if (!quoted) {
            yield index;
        }
    }
}

export function splitSurgeParts(value) {
    const parts = [];
    let start = 0;
    for (const index of unquotedIndices(value)) {
        if (value[index] === ',') {
            parts.push(value.slice(start, index));
            start = index + 1;
        }
    }
    parts.push(value.slice(start));
    return parts;
}

export function stripSurgeComment(line) {
    // Unquoted credentials and URLs can contain comment markers without a preceding space.
    for (const index of unquotedIndices(line)) {
        const character = line[index];
        if ((character === ';' || (character === '/' && line[index + 1] === '/')) &&
            (index === 0 || /\s/.test(line[index - 1]))) {
            return line.slice(0, index).trim();
        }
    }
    return line.trim();
}

function parseSurgeValue(rawValue = '') {
    const trimmed = rawValue.trim();
    if (trimmed === '') return '';
    const unquoted = trimmed.replace(/^"(.*)"$/, '$1');
    const lower = unquoted.toLowerCase();
    if (lower === 'true') return true;
    if (lower === 'false') return false;
    if (/^-?\d+(\.\d+)?$/.test(unquoted)) {
        return Number(unquoted);
    }
    return unquoted;
}

export function convertSurgeIniToJson(content) {
    const lines = content.split(/\r?\n/);
    const config = {};
    let currentSection = null;

    const ensureObject = (key) => {
        if (!config[key]) config[key] = {};
        return config[key];
    };

    const ensureArray = (key) => {
        if (!config[key]) config[key] = [];
        return config[key];
    };

    for (const rawLine of lines) {
        const line = stripSurgeComment(rawLine);
        if (!line || line.startsWith('#')) {
            continue;
        }
        const sectionMatch = line.match(/^\[(.+)]$/);
        if (sectionMatch) {
            currentSection = sectionMatch[1].trim();
            continue;
        }
        if (!currentSection) {
            continue;
        }
        const sectionName = currentSection.toLowerCase();
        const rulesetName = currentSection.match(/^ruleset\s+(.+)$/i)?.[1].trim();
        if (sectionName === 'general' || sectionName === 'replica') {
            const equalsIndex = line.indexOf('=');
            if (equalsIndex === -1) continue;
            const key = line.slice(0, equalsIndex).trim();
            const value = line.slice(equalsIndex + 1).trim();
            if (!key) continue;
            const target = ensureObject(sectionName);
            target[key] = parseSurgeValue(value);
        } else if (sectionName === 'proxy') {
            ensureArray('proxies').push(line);
        } else if (sectionName === 'proxy group') {
            ensureArray('proxy-groups').push(line);
        } else if (sectionName === 'rule') {
            ensureArray('rules').push(line);
        } else if (rulesetName) {
            const rulesets = config.rulesets ??= Object.create(null);
            (rulesets[rulesetName] ??= []).push(line);
        } else {
            ensureArray(sectionName).push(line);
        }
    }

    if (!config.general && !config.replica && !config.proxies && !config['proxy-groups'] &&
        !config.rules && !config.rulesets) {
        throw new Error('Unable to parse Surge INI content');
    }

    return config;
}

export function parseSurgeConfigInput(content) {
    const trimmed = content.trim();
    if (!trimmed) {
        throw new Error('Config content is empty');
    }
    try {
        return { configObject: JSON.parse(trimmed), convertedFromIni: false };
    } catch {
        const converted = convertSurgeIniToJson(content);
        return { configObject: converted, convertedFromIni: true };
    }
}
