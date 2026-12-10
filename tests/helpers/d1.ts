// D1 stand-in on Node's built-in SQLite, loaded with the real migration.
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import type { D1Like, D1Statement } from "../../src/lib/keys.js";

export function memoryD1(): D1Like & { raw: DatabaseSync } {
  const raw = new DatabaseSync(":memory:");
  raw.exec(readFileSync(new URL("../../migrations/0001_free_keys.sql", import.meta.url), "utf8"));
  const statement = (sql: string, values: unknown[] = []): D1Statement => ({
    bind: (...next: unknown[]) => statement(sql, next),
    first: async <T>() => (raw.prepare(sql).get(...(values as never[])) ?? null) as T | null,
    run: async () => ({ meta: { changes: Number(raw.prepare(sql).run(...(values as never[])).changes) } }),
    all: async <T>() => ({ results: raw.prepare(sql).all(...(values as never[])) as T[] }),
  });
  return { prepare: (sql: string) => statement(sql), raw };
}
