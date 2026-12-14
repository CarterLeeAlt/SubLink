function defaultGetName(item) {
    return item?.name || item?.tag || '';
}

function defaultSetName(item, name) {
    if (item) {
        if ('name' in item) {
            item.name = name;
        } else if ('tag' in item) {
            item.tag = name;
        }
    }
}

function defaultIsSame(a, b) {
    return JSON.stringify(a) === JSON.stringify(b);
}

export function addProxyWithDedup(collection, proxy, { getName = defaultGetName, setName = defaultSetName, isSame = defaultIsSame } = {}) {
    if (!proxy) return;
    if (!Array.isArray(collection)) {
        throw new Error('addProxyWithDedup expects the target collection to be an array');
    }

    let candidate = proxy;
    const targetName = getName(candidate) || '';
    const matched = collection.find(item => isSame(item, candidate));
    if (matched !== undefined) {
        return { action: 'deduped', originalName: targetName, finalName: getName(matched) || '' };
    }

    const usedNames = new Set(collection.map(item => getName(item) || ''));
    if (usedNames.has(targetName) && typeof setName === 'function' && targetName) {
        let suffix = 2;
        while (usedNames.has(`${targetName} ${suffix}`)) suffix += 1;
        const updated = setName(candidate, `${targetName} ${suffix}`);
        if (typeof updated !== 'undefined') {
            candidate = updated;
        }
    }

    collection.push(candidate);
    const finalName = getName(candidate) || '';
    return { action: finalName === targetName ? 'added' : 'renamed', originalName: targetName, finalName };
}

export function durationSeconds(value) {
    if (typeof value === 'number') return Number.isFinite(value) && value >= 0 ? Math.trunc(value) : undefined;
    if (typeof value !== 'string') return undefined;
    const duration = value.trim();
    if (/^\d+$/.test(duration)) return durationSeconds(Number(duration));
    if (!/^(?:\d+(?:\.\d+)?(?:ms|s|m|h))+$/.test(duration)) return undefined;
    const secondsPerUnit = { ms: 0.001, s: 1, m: 60, h: 3600 };
    let seconds = 0;
    for (const [, amount, unit] of duration.matchAll(/(\d+(?:\.\d+)?)(ms|s|m|h)/g)) {
        seconds += Number(amount) * secondsPerUnit[unit];
    }
    return durationSeconds(seconds);
}
