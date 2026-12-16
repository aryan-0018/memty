import type { NextConfig } from 'next';
import { readFileSync } from 'node:fs';

/**
 * Set PAGES_BASE_PATH (for example "/memty") to build the static GitHub Pages
 * site: a static export served from a sub-path. Without it, this is the
 * normal server build used by `npm run dev` and `npm start`.
 */
const pagesBasePath = process.env.PAGES_BASE_PATH;
const isPagesBuild = pagesBasePath !== undefined;
// Local builds use the Python package version; Pages supplies the published PyPI version.
const projectSection = readFileSync('pyproject.toml', 'utf8').split(/^\[project\]\s*$/m)[1]?.split(/^\[/m)[0];
const packageVersion = projectSection?.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
const memtyVersion = process.env.NEXT_PUBLIC_MEMTY_VERSION ?? packageVersion;
if (!memtyVersion || !/^\d+\.\d+\.\d+$/.test(memtyVersion)) {
  throw new Error('A stable Memty package version is required to build the website.');
}

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  outputFileTracingRoot: process.cwd(),
  env: {
    NEXT_PUBLIC_BASE_PATH: pagesBasePath ?? '',
    NEXT_PUBLIC_MEMTY_VERSION: memtyVersion,
  },
  ...(isPagesBuild
    ? {
        output: 'export',
        basePath: pagesBasePath || undefined,
        trailingSlash: true,
        images: { unoptimized: true },
      }
    : {
        async headers() {
          return [{
            source: '/:path*',
            headers: [
              { key: 'X-Content-Type-Options', value: 'nosniff' },
              { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
              { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
            ],
          }];
        },
      }),
};

export default nextConfig;
