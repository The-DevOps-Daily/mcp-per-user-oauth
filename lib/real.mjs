// Builds the two real clients from the env file. Used by every script that
// talks to github.com or Arcade.
import Arcade from '@arcadeai/arcadejs';
import { join } from 'node:path';
import { loadEnv, need } from './env.mjs';
import { TokenStore } from '../tokenstore/store.mjs';
import { loadKeys } from '../tokenstore/crypto.mjs';
import { GitHubUserAuth } from '../tokenstore/github.mjs';

export const ROOT = join(import.meta.dirname, '..');

export function config() {
  const envFile = loadEnv();
  return {
    envFile,
    users: [
      { appUser: need('APP_USER_A'), login: need('GITHUB_LOGIN_A') },
      { appUser: need('APP_USER_B'), login: need('GITHUB_LOGIN_B') },
    ],
    publicRepo: process.env.BENCH_REPO || 'The-DevOps-Daily/devops-daily',
    redirectBase: process.env.REDIRECT_BASE || 'http://127.0.0.1:8787',
  };
}

export function tokenStoreAuth(cfg) {
  const store = new TokenStore(process.env.TOKEN_DB || join(ROOT, 'tokens.db'), loadKeys(need('TOKEN_STORE_KEYS')));
  return new GitHubUserAuth({ store, clientId: need('GH_APP_CLIENT_ID'), clientSecret: need('GH_APP_CLIENT_SECRET'),
    redirectUri: `${cfg.redirectBase}/callback` });
}

export function arcadeClient() {
  return new Arcade({ apiKey: need('ARCADE_API_KEY') });
}

export const ARCADE_GET_REPO = process.env.ARCADE_GET_REPO_TOOL || 'Github.GetRepository';
export const ARCADE_WHOAMI = process.env.ARCADE_WHOAMI_TOOL || 'Github.WhoAmI';
