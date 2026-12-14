import { readFile, realpath } from 'fs/promises';
import path from 'path';

const MIME_TYPES = {
    '.ico': 'image/x-icon',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.html': 'text/html',
    '.css': 'text/css',
    '.js': 'text/javascript',
    '.json': 'application/json',
    '.txt': 'text/plain',
    '.woff2': 'font/woff2',
    '.woff': 'font/woff',
    '.ttf': 'font/ttf'
};

function isWithinRoot(root, targetPath) {
    const rel = path.relative(root, targetPath);
    return Boolean(rel) && !rel.startsWith('..') && !path.isAbsolute(rel);
}

export function createFileAssetFetcher(rootDirectory = 'public') {
    const root = path.resolve(rootDirectory);
    return async (request) => {
        const url = new URL(request.url);
        let pathname;
        try {
            pathname = decodeURIComponent(url.pathname);
        } catch {
            return new Response('Not found', { status: 404 });
        }
        if (pathname.includes('\0') || pathname.includes('\\') || pathname.split('/').includes('..')) {
            return new Response('Not found', { status: 404 });
        }
        const relativePath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const targetPath = path.resolve(root, relativePath);

        if (!isWithinRoot(root, targetPath)) {
            return new Response('Not found', { status: 404 });
        }

        try {
            // A link inside the static directory can still point outside it.
            const [realRoot, realTarget] = await Promise.all([realpath(root), realpath(targetPath)]);
            if (!isWithinRoot(realRoot, realTarget)) {
                return new Response('Not found', { status: 404 });
            }
            const fileBuffer = await readFile(realTarget);
            const extension = path.extname(targetPath).toLowerCase();
            const contentType = MIME_TYPES[extension] || 'application/octet-stream';
            return new Response(fileBuffer, {
                headers: {
                    'Content-Type': contentType,
                    'Cache-Control': 'public, max-age=86400'
                }
            });
        } catch {
            return new Response('Not found', { status: 404 });
        }
    };
}
