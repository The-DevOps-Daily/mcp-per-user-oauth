// Loads KEY=VALUE lines from the file named by DEMO_ENV_FILE (default
// ~/.config/mcp-per-user-oauth.env). Secrets never go through argv.
import { readFileSync, existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export function loadEnv() {
  const file = process.env.DEMO_ENV_FILE || join(homedir(), '.config', 'mcp-per-user-oauth.env');
  if (!existsSync(file)) return file;
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^['"]|['"]$/g, '');
  }
  return file;
}

export function need(name) {
  const v = process.env[name];
  if (!v) throw new Error(`missing ${name} (set it in the env file, see .env.example)`);
  return v;
}
