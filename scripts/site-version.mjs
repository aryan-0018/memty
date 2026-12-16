import { pathToFileURL } from 'node:url';

export async function publishedVersion(fetchRelease = fetch) {
  const response = await fetchRelease('https://pypi.org/pypi/memty/json', {
    signal: AbortSignal.timeout(15_000),
    redirect: 'error',
    headers: { Accept: 'application/json' },
  });
  if (!response.ok) throw new Error(`PyPI version lookup failed: HTTP ${response.status}`);
  const data = await response.json();
  const version = data?.info?.version;
  if (data?.info?.name !== 'memty' || typeof version !== 'string' || !/^\d+\.\d+\.\d+$/.test(version)) {
    throw new Error('PyPI did not return a stable Memty version.');
  }
  if (!Array.isArray(data.urls) || !data.urls.some(file => file.yanked === false)) {
    throw new Error('The PyPI release has no available distribution.');
  }
  return version;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  // Only validated digits and dots can enter the Actions environment file.
  console.log(`NEXT_PUBLIC_MEMTY_VERSION=${await publishedVersion()}`);
}
