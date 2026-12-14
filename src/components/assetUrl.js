import manifest from '../../public/assets/manifest.json' with { type: 'json' };

export const assetUrl = (filename) => `/assets/${filename}?v=${manifest[filename]}`;
