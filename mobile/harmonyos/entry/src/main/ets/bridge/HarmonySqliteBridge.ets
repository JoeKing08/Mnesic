import relationalStore from '@ohos.data.relationalStore';
import type common from '@ohos.app.ability.common';

/**
 * HarmonyOS RelationalStore (`RdbStore`) bridge implementing the Mnesic
 * SQLite adapter contract (`open`, `exec`, `run`, `get`, `all`, `close`).
 */
export class HarmonySqliteBridge {
  private nextHandle: number = 1;
  private handles: Map<number, relationalStore.RdbStore> = new Map();

  async open(context: common.UIAbilityContext, dbName: string): Promise<number> {
    const store = await relationalStore.getRdbStore(context, {
      name: dbName,
      securityLevel: relationalStore.SecurityLevel.S2,
    });
    const id = this.nextHandle++;
    this.handles.set(id, store);
    return id;
  }

  async exec(handle: number, sql: string): Promise<void> {
    const store = this.requireStore(handle);
    const statements = this.splitSqlStatements(sql);
    if (statements.length <= 1) {
      if (statements.length === 1) {
        await store.executeSql(statements[0]);
      }
      return;
    }
    const hasPragma = statements.some((s) => s.trimStart().toUpperCase().startsWith('PRAGMA'));
    if (hasPragma) {
      for (const stmt of statements) {
        await store.executeSql(stmt);
      }
      return;
    }
    store.beginTransaction();
    try {
      for (const stmt of statements) {
        await store.executeSql(stmt);
      }
      store.commit();
    } catch (err) {
      store.rollBack();
      throw err;
    }
  }

  private splitSqlStatements(sql: string): Array<string> {
    const out: Array<string> = [];
    let cur = '';
    let inSingleQuote = false;
    let inLineComment = false;
    let i = 0;
    while (i < sql.length) {
      const ch = sql.charAt(i);
      if (inLineComment) {
        if (ch === '\n') {
          inLineComment = false;
          cur += ch;
        }
        i += 1;
        continue;
      }
      if (!inSingleQuote && ch === '-' && i + 1 < sql.length && sql.charAt(i + 1) === '-') {
        inLineComment = true;
        i += 2;
        continue;
      }
      if (ch === '\'') {
        cur += ch;
        if (inSingleQuote && i + 1 < sql.length && sql.charAt(i + 1) === '\'') {
          cur += '\'';
          i += 2;
          continue;
        }
        inSingleQuote = !inSingleQuote;
        i += 1;
        continue;
      }
      if (ch === ';' && !inSingleQuote) {
        const trimmed = cur.trim();
        if (trimmed.length > 0) out.push(trimmed);
        cur = '';
        i += 1;
        continue;
      }
      cur += ch;
      i += 1;
    }
    const tail = cur.trim();
    if (tail.length > 0) out.push(tail);
    return out;
  }

  async run(handle: number, sql: string, params: Array<relationalStore.ValueType>): Promise<number> {
    const store = this.requireStore(handle);
    await store.executeSql(sql, params);
    const rs = await store.querySql('SELECT changes() AS changes');
    try {
      if (rs.goToFirstRow()) {
        return Number(rs.getLong(0));
      }
      return 0;
    } finally {
      rs.close();
    }
  }

  async all(
    handle: number,
    sql: string,
    params: Array<relationalStore.ValueType>,
  ): Promise<Array<Record<string, Object | null>>> {
    const rs = await this.requireStore(handle).querySql(sql, params);
    const out: Array<Record<string, Object | null>> = [];
    try {
      const cols = rs.columnNames;
      while (rs.goToNextRow()) {
        const row: Record<string, Object | null> = {};
        for (let i = 0; i < cols.length; i += 1) {
          if (rs.isColumnNull(i)) {
            row[cols[i]] = null;
            continue;
          }
          const colType = rs.getColumnType(i);
          if (colType === relationalStore.ColumnType.INTEGER) {
            row[cols[i]] = rs.getLong(i);
          } else if (colType === relationalStore.ColumnType.REAL) {
            row[cols[i]] = rs.getDouble(i);
          } else if (colType === relationalStore.ColumnType.BLOB) {
            row[cols[i]] = rs.getBlob(i);
          } else {
            row[cols[i]] = rs.getString(i);
          }
        }
        out.push(row);
      }
    } finally {
      rs.close();
    }
    return out;
  }

  async close(handle: number): Promise<void> {
    const store = this.handles.get(handle);
    this.handles.delete(handle);
    if (store) {
      await store.close();
    }
  }

  private requireStore(handle: number): relationalStore.RdbStore {
    const store = this.handles.get(handle);
    if (!store) {
      throw new Error(`HarmonyOS RdbStore handle ${handle} is not open`);
    }
    return store;
  }
}
