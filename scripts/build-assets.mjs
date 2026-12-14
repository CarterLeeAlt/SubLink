import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { build, transform } from 'esbuild';

const require = createRequire(import.meta.url);
const root = path.resolve(import.meta.dirname, '..');
const modules = path.join(root, 'node_modules');
const assets = path.join(root, 'public', 'assets');
const fontawesome = path.join('@fortawesome', 'fontawesome-free');

await Promise.all([
    mkdir(path.join(assets, 'fontawesome/css'), { recursive: true }),
    mkdir(path.join(assets, 'fontawesome/webfonts'), { recursive: true })
]);

execFileSync(process.execPath, [
    require.resolve('tailwindcss/lib/cli.js'),
    '--config', 'tailwind.config.cjs',
    '--input', 'src/styles/app.css',
    '--output', 'public/assets/app.css',
    '--minify'
], { cwd: root, stdio: 'inherit' });

const files = [
    ['alpinejs/dist/cdn.min.js', 'alpine.min.js'],
    ['js-yaml/dist/js-yaml.min.js', 'js-yaml.min.js'],
    ...['fa-solid-900.woff2', 'fa-brands-400.woff2'].map((font) => [
        path.join(fontawesome, 'webfonts', font),
        `fontawesome/webfonts/${font}`
    ])
];

await Promise.all([
    ...files.map(([source, destination]) => copyFile(path.join(modules, source), path.join(assets, destination))),
    build({
        entryPoints: [path.join(root, 'src/client/formEntry.js')],
        outfile: path.join(assets, 'form.min.js'),
        bundle: true,
        format: 'iife',
        platform: 'browser',
        minify: true
    }),
    buildQrcode(),
    buildFontAwesomeCss()
]);

const outputs = ['app.css', 'fontawesome/css/all.min.css', 'qrcode.min.js', 'form.min.js', ...files.map(([, destination]) => destination)];
const manifest = Object.fromEntries(await Promise.all(outputs.map(async (filename) => {
    const bytes = await readFile(path.join(assets, filename));
    return [filename, createHash('sha256').update(bytes).digest('hex').slice(0, 8)];
})));
await writeFile(path.join(assets, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);

async function buildQrcode() {
    const qrcodeDir = path.join(modules, 'qrcode-generator');
    const output = path.join(assets, 'qrcode.min.js');
    try {
        await copyFile(path.join(qrcodeDir, 'qrcode.min.js'), output);
    } catch (error) {
        if (error.code !== 'ENOENT') throw error;
        const source = await readFile(path.join(qrcodeDir, 'qrcode.js'), 'utf8');
        // Preserve the upstream credit when minifying the classic browser script.
        const banner = source.split(/\r?\n\r?\n/, 1)[0];
        const { code } = await transform(source, { minify: true, banner });
        await writeFile(output, code);
    }
}

async function buildFontAwesomeCss() {
    const css = await Promise.all(['fontawesome', 'solid', 'brands'].map((style) =>
        readFile(path.join(modules, fontawesome, 'css', `${style}.min.css`), 'utf8')
    ));
    // This bundle ships only the WOFF2 files referenced by the active icon styles.
    const combined = css.join('\n').replace(/,\s*url\(\.\.\/webfonts\/[^)]+\.ttf\)\s*format\("truetype"\)/g, '');
    await writeFile(path.join(assets, 'fontawesome/css/all.min.css'), combined);
}
