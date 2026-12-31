#include <sqlite3.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct bd_cache {
    sqlite3 *db;
    sqlite3_stmt *stmt_bin;
    sqlite3_stmt *stmt_get;
    sqlite3_stmt *stmt_put;
    sqlite3_stmt *stmt_cnt;
} bd_cache;

static char *dup_slice(const uint8_t *p, size_t n) {
    char *s = (char *)malloc(n + 1u);
    if (!s) return NULL;
    if (n > 0u && p) memcpy(s, p, n);
    s[n] = '\0';
    return s;
}

uint64_t bd_api_cache_open(const uint8_t *path, size_t path_len) {
    if (!path || path_len == 0u) return 0u;
    char *cpath = dup_slice(path, path_len);
    if (!cpath) return 0u;

    bd_cache *c = (bd_cache *)calloc(1u, sizeof(bd_cache));
    if (!c) {
        free(cpath);
        return 0u;
    }

    if (sqlite3_open(cpath, &c->db) != SQLITE_OK) {
        if (c->db) sqlite3_close(c->db);
        free(c);
        free(cpath);
        return 0u;
    }
    free(cpath);

    const char *schema =
        "CREATE TABLE IF NOT EXISTS artifacts ("
        "bin_hash TEXT NOT NULL, addr INTEGER NOT NULL, mode INTEGER NOT NULL, "
        "ov_hash TEXT NOT NULL, body TEXT NOT NULL, "
        "PRIMARY KEY (bin_hash, addr, mode, ov_hash));"
        "CREATE TABLE IF NOT EXISTS binaries ("
        "bin_hash TEXT PRIMARY KEY, path TEXT NOT NULL, format TEXT NOT NULL, "
        "arch TEXT NOT NULL, funcs INTEGER NOT NULL);";
    if (sqlite3_exec(c->db, schema, NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_close(c->db);
        free(c);
        return 0u;
    }

    sqlite3_prepare_v2(c->db,
        "INSERT OR REPLACE INTO binaries (bin_hash, path, format, arch, funcs) VALUES (?1, ?2, ?3, ?4, ?5)",
        -1, &c->stmt_bin, NULL);
    sqlite3_prepare_v2(c->db,
        "SELECT body FROM artifacts WHERE bin_hash = ?1 AND addr = ?2 AND mode = ?3 AND ov_hash = ?4 LIMIT 1",
        -1, &c->stmt_get, NULL);
    sqlite3_prepare_v2(c->db,
        "INSERT OR REPLACE INTO artifacts (bin_hash, addr, mode, ov_hash, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        -1, &c->stmt_put, NULL);
    sqlite3_prepare_v2(c->db,
        "SELECT COUNT(*) FROM artifacts WHERE bin_hash = ?1",
        -1, &c->stmt_cnt, NULL);

    if (!c->stmt_bin || !c->stmt_get || !c->stmt_put || !c->stmt_cnt) {
        if (c->stmt_bin) sqlite3_finalize(c->stmt_bin);
        if (c->stmt_get) sqlite3_finalize(c->stmt_get);
        if (c->stmt_put) sqlite3_finalize(c->stmt_put);
        if (c->stmt_cnt) sqlite3_finalize(c->stmt_cnt);
        sqlite3_close(c->db);
        free(c);
        return 0u;
    }

    return (uint64_t)(uintptr_t)c;
}

void bd_api_cache_close(uint64_t h) {
    if (!h) return;
    bd_cache *c = (bd_cache *)(uintptr_t)h;
    if (c->stmt_bin) sqlite3_finalize(c->stmt_bin);
    if (c->stmt_get) sqlite3_finalize(c->stmt_get);
    if (c->stmt_put) sqlite3_finalize(c->stmt_put);
    if (c->stmt_cnt) sqlite3_finalize(c->stmt_cnt);
    if (c->db) sqlite3_close(c->db);
    free(c);
}

int32_t bd_api_cache_tx(uint64_t h, int32_t op) {
    if (!h) return -1;
    bd_cache *c = (bd_cache *)(uintptr_t)h;
    const char *sql = (op == 0) ? "BEGIN" : (op == 1) ? "COMMIT" : "ROLLBACK";
    return (sqlite3_exec(c->db, sql, NULL, NULL, NULL) == SQLITE_OK) ? 0 : -1;
}

int32_t bd_api_cache_record_binary(
    uint64_t h,
    const uint8_t *bin_hash, size_t bh_len,
    const uint8_t *path, size_t p_len,
    const uint8_t *fmt, size_t fmt_len,
    const uint8_t *arch, size_t arch_len,
    int64_t funcs
) {
    if (!h) return -1;
    bd_cache *c = (bd_cache *)(uintptr_t)h;
    sqlite3_stmt *s = c->stmt_bin;
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
    sqlite3_bind_text(s, 1, (const char *)bin_hash, (int)bh_len, SQLITE_STATIC);
    sqlite3_bind_text(s, 2, (const char *)path, (int)p_len, SQLITE_STATIC);
    sqlite3_bind_text(s, 3, (const char *)fmt, (int)fmt_len, SQLITE_STATIC);
    sqlite3_bind_text(s, 4, (const char *)arch, (int)arch_len, SQLITE_STATIC);
    sqlite3_bind_int64(s, 5, funcs);
    int rc = sqlite3_step(s);
    sqlite3_reset(s);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int32_t bd_api_cache_get(
    uint64_t h,
    const uint8_t *bin_hash, size_t bh_len,
    int64_t addr,
    int32_t mode,
    const uint8_t *ov_hash, size_t ov_len,
    uint8_t *out_buf, size_t out_cap,
    uint64_t *out_len
) {
    if (out_len) *out_len = 0u;
    if (!h || !out_buf || !out_len) return -1;
    bd_cache *c = (bd_cache *)(uintptr_t)h;
    sqlite3_stmt *s = c->stmt_get;
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
    sqlite3_bind_text(s, 1, (const char *)bin_hash, (int)bh_len, SQLITE_STATIC);
    sqlite3_bind_int64(s, 2, addr);
    sqlite3_bind_int(s, 3, mode);
    sqlite3_bind_text(s, 4, (const char *)ov_hash, (int)ov_len, SQLITE_STATIC);
    int rc = sqlite3_step(s);
    int32_t ret = 1; // miss
    if (rc == SQLITE_ROW) {
        const unsigned char *txt = sqlite3_column_text(s, 0);
        int n = sqlite3_column_bytes(s, 0);
        if (txt && n >= 0) {
            if ((size_t)n <= out_cap) {
                if (n > 0) memcpy(out_buf, txt, (size_t)n);
                *out_len = (uint64_t)n;
                ret = 0; // hit
            } else {
                *out_len = (uint64_t)n;
                ret = 2; // buffer too small
            }
        }
    } else if (rc != SQLITE_DONE) {
        ret = -1;
    }
    sqlite3_reset(s);
    return ret;
}

int32_t bd_api_cache_put(
    uint64_t h,
    const uint8_t *bin_hash, size_t bh_len,
    int64_t addr,
    int32_t mode,
    const uint8_t *ov_hash, size_t ov_len,
    const uint8_t *body, size_t body_len
) {
    if (!h) return -1;
    bd_cache *c = (bd_cache *)(uintptr_t)h;
    sqlite3_stmt *s = c->stmt_put;
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
    sqlite3_bind_text(s, 1, (const char *)bin_hash, (int)bh_len, SQLITE_STATIC);
    sqlite3_bind_int64(s, 2, addr);
    sqlite3_bind_int(s, 3, mode);
    sqlite3_bind_text(s, 4, (const char *)ov_hash, (int)ov_len, SQLITE_STATIC);
    sqlite3_bind_text(s, 5, (const char *)body, (int)body_len, SQLITE_STATIC);
    int rc = sqlite3_step(s);
    sqlite3_reset(s);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int64_t bd_api_cache_count(uint64_t h, const uint8_t *bin_hash, size_t bh_len) {
    if (!h) return 0;
    bd_cache *c = (bd_cache *)(uintptr_t)h;
    sqlite3_stmt *s = c->stmt_cnt;
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
    sqlite3_bind_text(s, 1, (const char *)bin_hash, (int)bh_len, SQLITE_STATIC);
    int64_t cnt = 0;
    if (sqlite3_step(s) == SQLITE_ROW) {
        cnt = sqlite3_column_int64(s, 0);
    }
    sqlite3_reset(s);
    return cnt;
}
