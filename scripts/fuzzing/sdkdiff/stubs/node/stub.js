'use strict';
// Node-SDK leg of the cross-SDK differential: one JSON request on stdin, one
// JSON response on stdout. Calls the SDK; never prints the token. The SDK
// checkout is named by SDKDIFF_SDKS_DIR.
const crypto = require('crypto');
const path = require('path');
const sdk = require(path.join(process.env.SDKDIFF_SDKS_DIR || '', 'node', 'keyorix.js'));

const sha = (s) => crypto.createHash('sha256').update(String(s), 'utf8').digest('hex').slice(0, 12);

function classify(err) {
  const r = { status: 'error', class: 'other', native: (err && err.constructor && err.constructor.name) || 'Error' };
  if (err && Number.isInteger(err.statusCode)) r.http_status = err.statusCode;
  if (err instanceof sdk.AuthError) r.class = 'auth';
  else if (err instanceof sdk.ForbiddenError) r.class = 'forbidden';
  else if (err instanceof sdk.SecretAlreadyExistsError) r.class = 'conflict';
  else if (err instanceof sdk.SecretNotFoundError || err instanceof sdk.NotFoundError) r.class = 'not_found';
  else if (r.http_status === 400 || r.http_status === 422) r.class = 'validation';
  return r;
}

async function main(q) {
  let c;
  try {
    c = new sdk.Client(q.server, q.token, { timeout: 30000 });
  } catch (e) {
    return { status: 'error', class: 'other', native: 'construct' };
  }
  try {
    switch (q.op) {
      case 'create_secret': {
        const opts = q.description ? { description: q.description } : {};
        const s = await c.createSecret(q.project, q.environment, q.name, q.value, opts);
        return { status: 'ok', id: s.id, count: 0 };
      }
      case 'update_secret': {
        const s = await c.updateSecret(q.project, q.environment, q.name, q.value);
        return { status: 'ok', id: s.id, count: 0 };
      }
      case 'get_secret': {
        const v = await c.getSecretScoped(q.name, q.project, q.environment);
        return { status: 'ok', value_sha: sha(v), count: 0 };
      }
      case 'delete_secret':
        await c.deleteSecret(q.project, q.environment, q.name);
        return { status: 'ok', count: 0 };
      case 'list_secrets': {
        const l = await c.listSecretsScoped(q.project, q.environment);
        return { status: 'ok', count: l.length };
      }
      default:
        return { status: 'absent', count: 0 };
    }
  } catch (e) {
    return Object.assign(classify(e), { count: 0 });
  }
}

let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (d) => { input += d; });
process.stdin.on('end', async () => {
  let q;
  try {
    q = JSON.parse(input);
  } catch (e) {
    process.stdout.write(JSON.stringify({ driver_error: 'bad request' }) + '\n');
    process.exit(2);
  }
  process.stdout.write(JSON.stringify(await main(q)) + '\n');
});
