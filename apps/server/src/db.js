// Storage: SQLite through Node's built-in node:sqlite (no dependencies).
// One file holds the whole graph: targets, observations, domains, edges and the
// tables of each product. The Store class is the only place with SQL, so another
// backend (Postgres for large hosted deployments) can implement the same methods.

import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const MIGRATIONS = [
  `create table meta(key text primary key, value text);
   create table api_keys(id text primary key, key_hash text unique not null, name text, plan text not null, owner text,
     created_at text not null, disabled integer not null default 0);
   create table usage(key_id text not null, month text not null, kind text not null, count integer not null default 0,
     primary key(key_id, month, kind));
   create table targets(id integer primary key, kind text not null, value text not null, verdict text, score integer,
     confidence real, verdict_json text, first_seen text not null, last_checked text, checks integer not null default 0,
     parity_checked text, unique(kind, value));
   create table observations(id integer primary key, target_id integer not null, at text not null, identity text,
     status integer, content_sha256 text, verdict text, finding_ids text);
   create index observations_target on observations(target_id, at);
   create table domains(name text primary key, first_seen text not null, last_seen text not null, registered text,
     transferred text, registrar text, rdap_checked text);
   create table edges(src text not null, dst text not null, kind text not null, first_seen text not null, last_seen text not null,
     primary key(src, dst, kind));
   create index edges_dst on edges(dst, kind);
   create table feed(id integer primary key, url text unique not null, url_hash text not null, attack_type text, intent text,
     severity text, excerpt text, first_seen text not null, last_seen text not null, source text, active integer not null default 1,
     reviewed integer not null default 0);
   create index feed_hash on feed(url_hash);
   create table feed_changes(seq integer primary key autoincrement, feed_id integer not null, op text not null, hash text not null,
     at text not null);
   create table signals(id integer primary key, url_hash text not null, finding_ids text, verdict text, key_id text, at text not null);
   create index signals_hash on signals(url_hash);
   create table crawl_queue(id integer primary key, url text unique not null, priority integer not null default 0, reason text,
     not_before text not null, attempts integer not null default 0, status text not null default 'queued', last_error text);
   create table docs_sources(id text primary key, vendor text not null, urls text not null, official_domains text,
     official_scopes text, official_maintainers text, owner_key text, webhook text, created_at text not null, last_scanned text);
   create table docs_refs(id integer primary key, source_id text not null, ref_kind text not null, ecosystem text, name text not null,
     page_url text not null, line integer, status text not null, detail text, first_seen text not null, last_seen text not null,
     unique(source_id, ref_kind, ecosystem, name, page_url));
   create index docs_refs_name on docs_refs(ecosystem, name);
   create table brands(id text primary key, name text not null, slug text unique not null, aliases text, owner_key text, created_at text not null);
   create table brand_channels(id text primary key, brand_id text not null, kind text not null, value text not null, display text,
     status text not null, method text, token text, verified_at text, last_checked text, unique(kind, value));
   create table contact_sightings(id integer primary key, brand_id text, kind text not null, value text not null, display text,
     url text not null, context text, first_seen text not null, last_seen text not null, count integer not null default 1,
     unique(kind, value, url));
   create table merchant_reports(id integer primary key, domain text not null, reason text, source text, at text not null);
   create table ledger(seq integer primary key, prev_hash text, created_at text not null, receipt_json text not null,
     entry_hash text not null, signature text not null, kid text not null, key_id text, retain_until text, content blob);
   create table index_records(id integer primary key, edition text not null, provider text not null, record_json text not null);`,
];

export function nowIso() {
  return new Date().toISOString();
}

export function openDb(path) {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec('pragma journal_mode = wal; pragma foreign_keys = on; pragma busy_timeout = 5000;');
  db.exec('create table if not exists schema_version(version integer not null)');
  const row = db.prepare('select version from schema_version').get();
  let version = row?.version ?? 0;
  if (!row) db.prepare('insert into schema_version(version) values (0)').run();
  for (; version < MIGRATIONS.length; version++) {
    db.exec('begin');
    try {
      db.exec(MIGRATIONS[version]);
      db.prepare('update schema_version set version = ?').run(version + 1);
      db.exec('commit');
    } catch (e) {
      db.exec('rollback');
      throw e;
    }
  }
  return db;
}

/** Run fn inside a transaction. */
export function tx(db, fn) {
  db.exec('begin immediate');
  try {
    const r = fn();
    db.exec('commit');
    return r;
  } catch (e) {
    db.exec('rollback');
    throw e;
  }
}

export const json = (v) => (v === undefined ? null : JSON.stringify(v));
export const parse = (s, d = null) => {
  if (s === null || s === undefined) return d;
  try { return JSON.parse(s); } catch { return d; }
};
