import assert from 'node:assert/strict';
import test from 'node:test';
import { publishedVersion } from '../scripts/site-version.mjs';

const release = (version = '0.2.3') => ({
  info: { name: 'memty', version }, urls: [{ yanked: false }],
});
const response = data => async () => ({ ok: true, json: async () => data });

test('uses the available published version, including future releases', async () => {
  assert.equal(await publishedVersion(response(release())), '0.2.3');
  assert.equal(await publishedVersion(response(release('1.20.30'))), '1.20.30');
});

test('rejects prereleases, wrong packages, and environment-file injection', async () => {
  for (const version of ['0.3.0rc1', 'v0.3.0', '0.3.0\nOTHER=value', null]) {
    await assert.rejects(publishedVersion(response(release(version))));
  }
  await assert.rejects(publishedVersion(response({ ...release(), info: { name: 'other', version: '1.0.0' } })));
});

test('fails the build on lookup errors or unavailable releases', async () => {
  await assert.rejects(publishedVersion(async () => ({ ok: false, status: 503 })));
  await assert.rejects(publishedVersion(async () => { throw new Error('network failed'); }));
  await assert.rejects(publishedVersion(response({ ...release(), urls: [] })));
  await assert.rejects(publishedVersion(response({ ...release(), urls: [{ yanked: true }] })));
});
