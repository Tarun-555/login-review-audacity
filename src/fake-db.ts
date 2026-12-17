import type { Database, Row } from './auth';

interface UserRecord {
  id: number;
  email: string;
  password_hash: string;
  [column: string]: unknown;
}

/**
 * Minimal in-memory stand-in for the users table. Supports the two statement
 * shapes used by the auth module:
 *   SELECT <cols> FROM users WHERE email = <value> [LIMIT n]
 *   INSERT INTO users (<cols>) VALUES (<values>) RETURNING <cols>
 * where <value> is either a '$n' placeholder or a single-quoted literal.
 */
export class FakeDatabase implements Database {
  readonly users: UserRecord[] = [];
  readonly log: { sql: string; params: unknown[] }[] = [];
  private nextId = 1;

  async query(sql: string, params: unknown[] = []): Promise<Row[]> {
    this.log.push({ sql, params });
    const text = sql.trim().replace(/\s+/g, ' ');

    const select = text.match(/^SELECT (.+) FROM users WHERE email = (\$\d+|'[^']*')(?: LIMIT (\d+))?$/i);
    if (select) {
      const [, cols, raw, limit] = select;
      const email = this.resolve(raw, params);
      const matches = this.users.filter((u) => u.email === email);
      return matches.slice(0, limit ? Number(limit) : undefined).map((u) => this.pick(u, cols));
    }

    const insert = text.match(/^INSERT INTO users \((.+)\) VALUES \((.+)\) RETURNING (.+)$/i);
    if (insert) {
      const [, cols, values, returning] = insert;
      const names = cols.split(',').map((c) => c.trim());
      const raws = values.split(',').map((v) => v.trim());
      const record: UserRecord = { id: this.nextId++, email: '', password_hash: '' };
      names.forEach((name, i) => {
        record[name] = this.resolve(raws[i], params);
      });
      this.users.push(record);
      return [this.pick(record, returning)];
    }

    throw new Error(`FakeDatabase: unsupported query: ${sql}`);
  }

  private resolve(raw: string, params: unknown[]): unknown {
    if (raw.startsWith('$')) return params[Number(raw.slice(1)) - 1];
    return raw.slice(1, -1);
  }

  private pick(record: UserRecord, cols: string): Row {
    if (cols.trim() === '*') return { ...record };
    const row: Row = {};
    for (const col of cols.split(',').map((c) => c.trim())) row[col] = record[col];
    return row;
  }
}
