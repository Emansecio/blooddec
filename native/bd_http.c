#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>
#include <zlib.h>

typedef struct bd_http_meta {
    uint32_t method;      // 0=bad, 1=POST, 2=GET, 3=DELETE, 4=other
    uint32_t flags;       // bit0=loopback_ok, bit1=path_is_mcp, bit2=keep_alive, bit3=eof
    uint32_t enc_pref;    // 0=none, 1=gzip, 2=deflate
    uint32_t sid_len;
    uint32_t body_len;
    uint32_t pad;
} bd_http_meta;

static int match_loopback_origin(const char *s, size_t n, const char *pfx, size_t plen) {
    if (n < plen || strncasecmp(s, pfx, plen) != 0) return 0;
    if (n == plen) return 1;
    if (s[plen] != ':') return 0;
    size_t dlen = n - (plen + 1u);
    if (dlen == 0u || dlen > 5u) return 0;
    uint32_t port = 0u;
    for (size_t i = plen + 1u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return 0;
        port = port * 10u + (uint32_t)(c - '0');
    }
    return port >= 1u && port <= 65535u;
}

static int is_loopback_origin_slice(const char *s, size_t n) {
    if (n == 0u) return 1;
    return match_loopback_origin(s, n, "http://127.0.0.1", 16u) ||
           match_loopback_origin(s, n, "http://localhost", 16u) ||
           match_loopback_origin(s, n, "http://[::1]", 12u) ||
           match_loopback_origin(s, n, "https://127.0.0.1", 17u) ||
           match_loopback_origin(s, n, "https://localhost", 17u) ||
           match_loopback_origin(s, n, "https://[::1]", 13u);
}

static int parse_content_length(const char *s, size_t n, size_t *out) {
    if (n == 0u) return 0;
    size_t v = 0u;
    for (size_t i = 0u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return 0;
        size_t d = (size_t)(c - '0');
        if (v > (SIZE_MAX - d) / 10u) return 0;
        v = v * 10u + d;
    }
    *out = v;
    return 1;
}

static int hdr_contains_ci(const char *val, size_t vlen, const char *tok, size_t tlen) {
    if (tlen == 0u || vlen < tlen) return 0;
    for (size_t i = 0u; i + tlen <= vlen; i++) {
        if (strncasecmp(val + i, tok, tlen) == 0) return 1;
    }
    return 0;
}

static const char *find_hdr_end(const char *buf, size_t len) {
    if (len < 4u) return NULL;
    return (const char *)memmem(buf, len, "\r\n\r\n", 4u);
}

static void tune_client_fd(int fd) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef TCP_QUICKACK
    setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
#endif
    struct timeval tv;
    tv.tv_sec = 30;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

int32_t bd_api_http_listen(uint32_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 128) != 0) {
        close(fd);
        return -1;
    }
    return (int32_t)fd;
}

int32_t bd_api_http_accept(int32_t listen_fd) {
    if (listen_fd < 0) return -1;
    for (;;) {
        int cfd = accept(listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        tune_client_fd(cfd);
        return (int32_t)cfd;
    }
}

void bd_api_http_close(int32_t fd) {
    if (fd >= 0) close(fd);
}

// Per-connection read state isn't needed for strict req/resp HTTP/1.1 keep-alive
// (single in-flight request per connection). Reads headers + exact Content-Length
// directly into out_buf (body starts at offset 0 of out_buf).
int32_t bd_api_http_read_req(
    int32_t fd,
    uint8_t *out_buf,
    size_t out_cap,
    uint8_t *out_sid,
    size_t out_sid_cap,
    bd_http_meta *meta
) {
    if (meta) memset(meta, 0, sizeof(*meta));
    if (fd < 0 || !out_buf || out_cap < 1024u || !meta) return -1;

    char hdr_stack[16384];
    char *rbuf = hdr_stack;
    size_t rcap = sizeof(hdr_stack);

    size_t got = 0u;
    const char *hend = NULL;
    while (got < rcap) {
        ssize_t n = recv(fd, rbuf + got, rcap - got, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            meta->flags |= 8u; // eof/timeout
            return 1;
        }
        got += (size_t)n;
        hend = find_hdr_end(rbuf, got);
        if (hend) break;
    }
    if (!hend) return -1;

    size_t hdr_bytes = (size_t)(hend - rbuf) + 4u;
    size_t line_end = 0u;
    while (line_end + 1u < hdr_bytes && !(rbuf[line_end] == '\r' && rbuf[line_end + 1u] == '\n')) {
        line_end++;
    }
    if (line_end == 0u) return -1;

    // Request line: METHOD PATH HTTP/1.x
    size_t sp1 = 0u;
    while (sp1 < line_end && rbuf[sp1] != ' ') sp1++;
    size_t sp2 = sp1 + 1u;
    while (sp2 < line_end && rbuf[sp2] != ' ') sp2++;
    if (sp1 == 0u || sp2 <= sp1 + 1u) return -1;

    if (sp1 == 4u && memcmp(rbuf, "POST", 4u) == 0) meta->method = 1u;
    else if (sp1 == 3u && memcmp(rbuf, "GET", 3u) == 0) meta->method = 2u;
    else if (sp1 == 6u && memcmp(rbuf, "DELETE", 6u) == 0) meta->method = 3u;
    else meta->method = 4u;

    const char *path = rbuf + sp1 + 1u;
    size_t plen = sp2 - (sp1 + 1u);
    const char *q = (const char *)memchr(path, '?', plen);
    if (q) plen = (size_t)(q - path);
    if (plen == 4u && memcmp(path, "/mcp", 4u) == 0) meta->flags |= 2u;

    int is_http10 = 0;
    if (sp2 + 1u < line_end) {
        const char *ver = rbuf + sp2 + 1u;
        size_t vlen = line_end - (sp2 + 1u);
        if (vlen >= 8u && memcmp(ver, "HTTP/1.0", 8u) == 0) is_http10 = 1;
    }

    int keep_alive = is_http10 ? 0 : 1;
    int origin_ok = 1;
    size_t clen = 0u;
    int has_clen = 0;
    int want_gzip = 0;
    int want_deflate = 0;
    int req_enc = 0; // 0=none, 1=gzip, 2=deflate

    // Scan headers in-place without allocations
    size_t pos = line_end + 2u;
    while (pos < hdr_bytes - 2u) {
        size_t le = pos;
        while (le + 1u < hdr_bytes && !(rbuf[le] == '\r' && rbuf[le + 1u] == '\n')) le++;
        if (le == pos) break;
        const char *colon = (const char *)memchr(rbuf + pos, ':', le - pos);
        if (colon) {
            size_t klen = (size_t)(colon - (rbuf + pos));
            const char *val = colon + 1u;
            size_t vlen = (rbuf + le) - val;
            while (vlen > 0u && (*val == ' ' || *val == '\t')) { val++; vlen--; }
            while (vlen > 0u && (val[vlen - 1u] == ' ' || val[vlen - 1u] == '\t')) vlen--;

            if (klen == 14u && strncasecmp(rbuf + pos, "content-length", 14u) == 0) {
                size_t parsed_cl = 0u;
                if (!parse_content_length(val, vlen, &parsed_cl)) return -1;
                if (has_clen && parsed_cl != clen) return -1;
                clen = parsed_cl;
                has_clen = 1;
            } else if (klen == 6u && strncasecmp(rbuf + pos, "origin", 6u) == 0) {
                origin_ok = is_loopback_origin_slice(val, vlen);
            } else if (klen == 14u && strncasecmp(rbuf + pos, "mcp-session-id", 14u) == 0) {
                size_t cp = (out_sid && out_sid_cap > 0u) ? (vlen < out_sid_cap ? vlen : out_sid_cap) : 0u;
                if (cp > 0u) memcpy(out_sid, val, cp);
                meta->sid_len = (uint32_t)cp;
            } else if (klen == 15u && strncasecmp(rbuf + pos, "accept-encoding", 15u) == 0) {
                if (hdr_contains_ci(val, vlen, "deflate", 7u)) want_deflate = 1;
                if (hdr_contains_ci(val, vlen, "gzip", 4u)) want_gzip = 1;
            } else if (klen == 16u && strncasecmp(rbuf + pos, "content-encoding", 16u) == 0) {
                if (hdr_contains_ci(val, vlen, "gzip", 4u)) req_enc = 1;
                else if (hdr_contains_ci(val, vlen, "deflate", 7u)) req_enc = 2;
            } else if (klen == 10u && strncasecmp(rbuf + pos, "connection", 10u) == 0) {
                if (hdr_contains_ci(val, vlen, "close", 5u)) keep_alive = 0;
                else if (hdr_contains_ci(val, vlen, "keep-alive", 10u)) keep_alive = 1;
            }
        }
        pos = le + 2u;
    }

    if (origin_ok) meta->flags |= 1u;
    if (keep_alive) meta->flags |= 4u;
    // Prefer deflate (smaller 6B framing vs 18B gzip) when client accepts it; else gzip.
    if (want_deflate) meta->enc_pref = 2u;
    else if (want_gzip) meta->enc_pref = 1u;

    if (clen > out_cap) return -1;
    size_t body_avail = got - hdr_bytes;
    if (body_avail > clen) body_avail = clen;
    if (body_avail > 0u) memcpy(out_buf, rbuf + hdr_bytes, body_avail);

    while (body_avail < clen) {
        ssize_t n = recv(fd, out_buf + body_avail, clen - body_avail, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            meta->flags |= 8u;
            return 1;
        }
        body_avail += (size_t)n;
    }

    if (req_enc != 0 && clen > 0u) {
        uint8_t *tmp_in = (uint8_t *)malloc(clen);
        if (!tmp_in) return -1;
        memcpy(tmp_in, out_buf, clen);
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        int wbits = (req_enc == 1) ? (15 + 16) : 15;
        if (inflateInit2(&zs, wbits) != Z_OK) {
            free(tmp_in);
            return -1;
        }
        zs.next_in = (Bytef *)tmp_in;
        zs.avail_in = (uInt)clen;
        zs.next_out = (Bytef *)out_buf;
        zs.avail_out = (uInt)out_cap;
        int irc = inflate(&zs, Z_FINISH);
        size_t dec_len = (size_t)zs.total_out;
        inflateEnd(&zs);
        free(tmp_in);
        if (irc != Z_STREAM_END) return -1;
        clen = dec_len;
    }

    meta->body_len = (uint32_t)clen;
    return 0;
}

static _Thread_local z_stream tl_gz_stream;
static _Thread_local int tl_gz_inited = 0;
static _Thread_local int tl_gz_level = -1;
static _Thread_local z_stream tl_df_stream;
static _Thread_local int tl_df_inited = 0;
static _Thread_local int tl_df_level = -1;

static size_t zlib_compress_buf(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap, int is_gzip, int level) {
    z_stream *zs = is_gzip ? &tl_gz_stream : &tl_df_stream;
    int *inited = is_gzip ? &tl_gz_inited : &tl_df_inited;
    int *cur_lvl = is_gzip ? &tl_gz_level : &tl_df_level;
    int wbits = is_gzip ? (15 + 16) : 15;
    if (!*inited || *cur_lvl != level) {
        if (*inited) deflateEnd(zs);
        memset(zs, 0, sizeof(*zs));
        if (deflateInit2(zs, level, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
            *inited = 0;
            return 0u;
        }
        *inited = 1;
        *cur_lvl = level;
    } else {
        deflateReset(zs);
    }
    zs->next_in = (Bytef *)src;
    zs->avail_in = (uInt)src_len;
    zs->next_out = (Bytef *)dst;
    zs->avail_out = (uInt)dst_cap;
    int rc = deflate(zs, Z_FINISH);
    return (rc == Z_STREAM_END) ? (size_t)zs->total_out : 0u;
}

static const char *status_phrase(int32_t status) {
    switch (status) {
        case 200: return "OK";
        case 202: return "Accepted";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        default:  return "Error";
    }
}

static size_t append_lit(char *dst, size_t pos, const char *s, size_t n) {
    memcpy(dst + pos, s, n);
    return pos + n;
}

static size_t append_u32(char *dst, size_t pos, uint32_t v) {
    char tmp[16];
    size_t n = 0u;
    if (v == 0u) {
        dst[pos++] = '0';
        return pos;
    }
    while (v > 0u) {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    while (n > 0u) dst[pos++] = tmp[--n];
    return pos;
}

static int write_all_iov(int fd, struct iovec *iov, int iovcnt) {
    while (iovcnt > 0) {
        ssize_t w = writev(fd, iov, iovcnt);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        size_t rem = (size_t)w;
        while (iovcnt > 0 && rem >= iov->iov_len) {
            rem -= iov->iov_len;
            iov++;
            iovcnt--;
        }
        if (iovcnt > 0 && rem > 0u) {
            iov->iov_base = (uint8_t *)iov->iov_base + rem;
            iov->iov_len -= rem;
        }
    }
    return 0;
}

static _Thread_local uint8_t *tl_zout = NULL;
static _Thread_local size_t tl_zout_cap = 0u;

static uint8_t *ensure_tl_zout(size_t need) {
    if (need <= tl_zout_cap && tl_zout) return tl_zout;
    size_t ncap = (need + 4095u) & ~(size_t)4095u;
    uint8_t *p = (uint8_t *)realloc(tl_zout, ncap);
    if (!p) return NULL;
    tl_zout = p;
    tl_zout_cap = ncap;
    return tl_zout;
}

static size_t format_http_hdr(
    char *hdr,
    int32_t status,
    const uint8_t *sid,
    size_t sid_len,
    size_t send_len,
    uint32_t used_enc,
    uint32_t keep_alive
) {
    size_t hp = 0u;
    hp = append_lit(hdr, hp, "HTTP/1.1 ", 9u);
    hp = append_u32(hdr, hp, (uint32_t)status);
    hdr[hp++] = ' ';
    const char *ph = status_phrase(status);
    hp = append_lit(hdr, hp, ph, strlen(ph));
    hp = append_lit(hdr, hp, "\r\n", 2u);

    if (!keep_alive) {
        hp = append_lit(hdr, hp, "Connection: close\r\n", 19u);
    }
    if (sid && sid_len > 0u && sid_len <= 64u) {
        hp = append_lit(hdr, hp, "Mcp-Session-Id: ", 16u);
        hp = append_lit(hdr, hp, (const char *)sid, sid_len);
        hp = append_lit(hdr, hp, "\r\n", 2u);
    }
    if (status != 204) {
        if (send_len > 0u) {
            hp = append_lit(hdr, hp, "Content-Type: application/json\r\n", 32u);
        }
        if (used_enc == 1u) {
            hp = append_lit(hdr, hp, "Content-Encoding: gzip\r\n", 24u);
        } else if (used_enc == 2u) {
            hp = append_lit(hdr, hp, "Content-Encoding: deflate\r\n", 27u);
        }
        hp = append_lit(hdr, hp, "Content-Length: ", 16u);
        hp = append_u32(hdr, hp, (uint32_t)send_len);
        hp = append_lit(hdr, hp, "\r\n", 2u);
    }
    hp = append_lit(hdr, hp, "\r\n", 2u);
    return hp;
}

int32_t bd_api_http_send_resp(
    int32_t fd,
    int32_t status,
    const uint8_t *sid,
    size_t sid_len,
    const uint8_t *body,
    size_t body_len,
    uint32_t enc_pref,
    uint32_t keep_alive,
    uint32_t comp_level
) {
    if (fd < 0) return -1;

    uint8_t stack_z[16384];
    uint8_t *zbuf = NULL;
    const uint8_t *send_body = body;
    size_t send_len = body_len;
    uint32_t used_enc = 0u; // 0=raw, 1=gzip, 2=deflate

    // Compress whenever payload is >=128B and compressed + Content-Encoding header < raw.
    if (enc_pref != 0u && body && body_len >= 128u) {
        size_t cap = compressBound((uLong)body_len) + 32u;
        if (cap <= sizeof(stack_z)) {
            zbuf = stack_z;
        } else {
            zbuf = ensure_tl_zout(cap);
        }
        if (zbuf) {
            int is_gzip = (enc_pref == 1u);
            int lvl = (comp_level >= 1u && comp_level <= 9u) ? (int)comp_level : 4;
            size_t zlen = zlib_compress_buf(body, body_len, zbuf, cap, is_gzip, lvl);
            size_t hdr_cost = is_gzip ? 24u : 27u;
            if (zlen > 0u && zlen + hdr_cost < body_len) {
                send_body = zbuf;
                send_len = zlen;
                used_enc = enc_pref;
            }
        }
    }

    char hdr[512];
    size_t hp = format_http_hdr(hdr, status, sid, sid_len, send_len, used_enc, keep_alive);

    struct iovec iov[2];
    int cnt = 1;
    iov[0].iov_base = hdr;
    iov[0].iov_len = hp;
    if (send_body && send_len > 0u) {
        iov[1].iov_base = (void *)send_body;
        iov[1].iov_len = send_len;
        cnt = 2;
    }

    int rc = write_all_iov(fd, iov, cnt);
#ifdef TCP_QUICKACK
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
#endif
    return (rc == 0) ? 0 : -1;
}

static size_t json_skip_ws(const uint8_t *b, size_t n, size_t p) {
    while (p < n && (b[p] == ' ' || b[p] == '\t' || b[p] == '\r' || b[p] == '\n')) p++;
    return p;
}

static size_t json_skip_str(const uint8_t *b, size_t n, size_t p) {
    if (p >= n || b[p] != '"') return p;
    p++;
    while (p < n) {
        if (b[p] == '\\' && p + 1u < n) { p += 2u; continue; }
        if (b[p] == '"') return p + 1u;
        p++;
    }
    return n;
}

static size_t json_skip_val(const uint8_t *b, size_t n, size_t p) {
    p = json_skip_ws(b, n, p);
    if (p >= n) return n;
    if (b[p] == '"') return json_skip_str(b, n, p);
    if (b[p] == '{' || b[p] == '[') {
        int depth = 0;
        while (p < n) {
            if (b[p] == '"') { p = json_skip_str(b, n, p); continue; }
            if (b[p] == '{' || b[p] == '[') depth++;
            else if (b[p] == '}' || b[p] == ']') {
                depth--;
                p++;
                if (depth == 0) return p;
                continue;
            }
            p++;
        }
        return n;
    }
    while (p < n && b[p] != ',' && b[p] != '}' && b[p] != ']' &&
           b[p] != ' ' && b[p] != '\t' && b[p] != '\r' && b[p] != '\n') {
        p++;
    }
    return p;
}

// Fast JSON-RPC helper: detect top-level static catalog methods
// (1=tools/list, 2=resources/list, 3=resources/templates/list, 4=prompts/list)
// and extract the raw top-level "id" token slice without false-matching nested args.
int32_t bd_api_http_classify_static_rpc(
    const uint8_t *body,
    size_t body_len,
    uint8_t *out_id,
    size_t out_id_cap,
    uint64_t *out_id_len
) {
    if (out_id_len) *out_id_len = 0u;
    if (!body || body_len < 16u || !out_id || out_id_cap < 4u || !out_id_len) return 0;

    size_t p = json_skip_ws(body, body_len, 0u);
    if (p >= body_len || body[p] != '{') return 0;
    p++;

    int kind = 0;
    int closed = 0;
    size_t id_st = 0u, id_en = 0u;
    while (p < body_len) {
        p = json_skip_ws(body, body_len, p);
        if (p >= body_len) return 0;
        if (body[p] == '}') {
            p = json_skip_ws(body, body_len, p + 1u);
            if (p != body_len) return 0;
            closed = 1;
            break;
        }
        if (body[p] == ',') { p++; continue; }
        if (body[p] != '"') return 0;
        size_t kst = p + 1u;
        size_t ken_q = json_skip_str(body, body_len, p);
        if (ken_q <= kst || body[ken_q - 1u] != '"') return 0;
        size_t klen = (ken_q - 1u) - kst;
        p = json_skip_ws(body, body_len, ken_q);
        if (p >= body_len || body[p] != ':') return 0;
        p = json_skip_ws(body, body_len, p + 1u);
        size_t vst = p;
        size_t ven = json_skip_val(body, body_len, p);
        if (ven <= vst) return 0;

        if (klen == 6u && memcmp(body + kst, "method", 6u) == 0) {
            size_t vlen = ven - vst;
            if (vlen == 12u && memcmp(body + vst, "\"tools/list\"", 12u) == 0) kind = 1;
            else if (vlen == 16u && memcmp(body + vst, "\"resources/list\"", 16u) == 0) kind = 2;
            else if (vlen == 26u && memcmp(body + vst, "\"resources/templates/list\"", 26u) == 0) kind = 3;
            else if (vlen == 14u && memcmp(body + vst, "\"prompts/list\"", 14u) == 0) kind = 4;
            else return 0;
        } else if (klen == 2u && memcmp(body + kst, "id", 2u) == 0) {
            id_st = vst;
            id_en = ven;
        }
        p = ven;
    }

    if (!closed || kind == 0 || id_en <= id_st) return 0;
    size_t ilen = id_en - id_st;
    if (ilen > out_id_cap) return 0;
    memcpy(out_id, body + id_st, ilen);
    *out_id_len = (uint64_t)ilen;
    return kind;
}

// Pre-compressed level-9 raw-DEFLATE suffix cache for static RPC catalog replies.
// Allows zero-recompress, zero-malloc, single-writev gzip/deflate prefix-splicing.
typedef struct bd_static_zslot {
    const uint8_t *key_ptr;
    size_t key_len;
    uint32_t key_crc;
    uint8_t *z_sfx;     // raw deflate (wbits=-15, level=9) of "<result_obj>}"
    size_t z_len;
    size_t raw_len;     // obj_len + 1
    uLong crc_sfx;      // crc32 of "<result_obj>}"
    uLong adler_sfx;    // adler32 of "<result_obj>}"
} bd_static_zslot;

#define BD_STATIC_ZSLOTS 4
static _Thread_local bd_static_zslot tl_zslots[BD_STATIC_ZSLOTS];
static _Thread_local uint32_t tl_zslot_rr = 0u;

static const bd_static_zslot *get_or_build_static_zslot(const uint8_t *result_obj, size_t obj_len) {
    size_t probe = obj_len < 64u ? obj_len : 64u;
    uint32_t kcrc = (uint32_t)crc32(0L, result_obj, (uInt)probe);
    for (int i = 0; i < BD_STATIC_ZSLOTS; i++) {
        if (tl_zslots[i].z_sfx && tl_zslots[i].key_ptr == result_obj &&
            tl_zslots[i].key_len == obj_len && tl_zslots[i].key_crc == kcrc) {
            return &tl_zslots[i];
        }
    }
    int slot = -1;
    for (int i = 0; i < BD_STATIC_ZSLOTS; i++) {
        if (!tl_zslots[i].z_sfx) { slot = i; break; }
    }
    if (slot < 0) {
        slot = (int)(tl_zslot_rr++ % BD_STATIC_ZSLOTS);
        free(tl_zslots[slot].z_sfx);
        memset(&tl_zslots[slot], 0, sizeof(tl_zslots[slot]));
    }

    size_t raw_len = obj_len + 1u;
    size_t zcap = compressBound((uLong)raw_len) + 32u;
    uint8_t *zbuf = (uint8_t *)malloc(zcap);
    if (!zbuf) return NULL;

    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (deflateInit2(&zs, Z_BEST_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        free(zbuf);
        return NULL;
    }
    uint8_t close_brace = '}';
    zs.next_in = (Bytef *)result_obj;
    zs.avail_in = (uInt)obj_len;
    zs.next_out = (Bytef *)zbuf;
    zs.avail_out = (uInt)zcap;
    int rc = deflate(&zs, Z_NO_FLUSH);
    if (rc == Z_OK) {
        zs.next_in = (Bytef *)&close_brace;
        zs.avail_in = 1u;
        rc = deflate(&zs, Z_FINISH);
    }
    size_t zlen = (size_t)zs.total_out;
    deflateEnd(&zs);
    if (rc != Z_STREAM_END || zlen == 0u) {
        free(zbuf);
        return NULL;
    }

    uLong c = crc32(0L, result_obj, (uInt)obj_len);
    c = crc32(c, &close_brace, 1u);
    uLong a = adler32(1L, result_obj, (uInt)obj_len);
    a = adler32(a, &close_brace, 1u);

    tl_zslots[slot].key_ptr = result_obj;
    tl_zslots[slot].key_len = obj_len;
    tl_zslots[slot].key_crc = kcrc;
    tl_zslots[slot].z_sfx = zbuf;
    tl_zslots[slot].z_len = zlen;
    tl_zslots[slot].raw_len = raw_len;
    tl_zslots[slot].crc_sfx = c;
    tl_zslots[slot].adler_sfx = a;
    return &tl_zslots[slot];
}

// Inject a cached static result object (`{"tools":[...]}` etc.) into
// `{"jsonrpc":"2.0","id":<id>,"result":<obj>}` and send via zero-recompress
// level-9 DEFLATE/GZIP prefix-splicing or zero-copy plain writev.
int32_t bd_api_http_send_static_rpc(
    int32_t fd,
    const uint8_t *sid,
    size_t sid_len,
    const uint8_t *id_tok,
    size_t id_len,
    const uint8_t *result_obj,
    size_t obj_len,
    uint32_t enc_pref,
    uint32_t keep_alive
) {
    if (fd < 0 || !id_tok || id_len == 0u || id_len > 192u || !result_obj || obj_len == 0u) return -1;

    uint8_t pfx[256];
    memcpy(pfx, "{\"jsonrpc\":\"2.0\",\"id\":", 22u);
    memcpy(pfx + 22u, id_tok, id_len);
    memcpy(pfx + 22u + id_len, ",\"result\":", 10u);
    size_t plen = 32u + id_len;
    size_t full_len = plen + obj_len + 1u;

    if (enc_pref != 0u && full_len >= 128u) {
        const bd_static_zslot *zs = get_or_build_static_zslot(result_obj, obj_len);
        if (zs) {
            int is_gzip = (enc_pref == 1u);
            size_t wrap_hdr = is_gzip ? 10u : 2u;
            size_t wrap_trl = is_gzip ? 8u : 4u;
            size_t ztotal = wrap_hdr + 5u + plen + zs->z_len + wrap_trl;
            size_t hdr_cost = is_gzip ? 24u : 27u;
            if (ztotal + hdr_cost < full_len) {
                char lead[800];
                size_t lp = format_http_hdr(lead, 200, sid, sid_len, ztotal, enc_pref, keep_alive);
                if (is_gzip) {
                    static const uint8_t gz_hdr[10] = {0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff};
                    memcpy(lead + lp, gz_hdr, 10u);
                    lp += 10u;
                } else {
                    lead[lp++] = (char)0x78;
                    lead[lp++] = (char)0xda;
                }
                // Non-final stored DEFLATE block (BFINAL=0, BTYPE=00) carrying the dynamic prefix
                uint16_t ulen = (uint16_t)plen;
                uint16_t nlen = (uint16_t)~ulen;
                lead[lp++] = 0x00;
                lead[lp++] = (char)(ulen & 0xffu);
                lead[lp++] = (char)((ulen >> 8) & 0xffu);
                lead[lp++] = (char)(nlen & 0xffu);
                lead[lp++] = (char)((nlen >> 8) & 0xffu);
                memcpy(lead + lp, pfx, plen);
                lp += plen;

                uint8_t trl[8];
                if (is_gzip) {
                    uLong cpfx = crc32(0L, pfx, (uInt)plen);
                    uint32_t comb = (uint32_t)crc32_combine(cpfx, zs->crc_sfx, (z_off_t)zs->raw_len);
                    uint32_t isz = (uint32_t)full_len;
                    trl[0] = (uint8_t)(comb & 0xffu);
                    trl[1] = (uint8_t)((comb >> 8) & 0xffu);
                    trl[2] = (uint8_t)((comb >> 16) & 0xffu);
                    trl[3] = (uint8_t)((comb >> 24) & 0xffu);
                    trl[4] = (uint8_t)(isz & 0xffu);
                    trl[5] = (uint8_t)((isz >> 8) & 0xffu);
                    trl[6] = (uint8_t)((isz >> 16) & 0xffu);
                    trl[7] = (uint8_t)((isz >> 24) & 0xffu);
                } else {
                    uLong apfx = adler32(1L, pfx, (uInt)plen);
                    uint32_t comb = (uint32_t)adler32_combine(apfx, zs->adler_sfx, (z_off_t)zs->raw_len);
                    trl[0] = (uint8_t)((comb >> 24) & 0xffu);
                    trl[1] = (uint8_t)((comb >> 16) & 0xffu);
                    trl[2] = (uint8_t)((comb >> 8) & 0xffu);
                    trl[3] = (uint8_t)(comb & 0xffu);
                }

                struct iovec iov[3];
                iov[0].iov_base = lead;
                iov[0].iov_len = lp;
                iov[1].iov_base = zs->z_sfx;
                iov[1].iov_len = zs->z_len;
                iov[2].iov_base = trl;
                iov[2].iov_len = wrap_trl;
                int rc = write_all_iov(fd, iov, 3);
#ifdef TCP_QUICKACK
                int one = 1;
                setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
#endif
                return (rc == 0) ? 0 : -1;
            }
        }
    }

    // Zero-copy plain JSON response via single writev
    char lead[800];
    size_t lp = format_http_hdr(lead, 200, sid, sid_len, full_len, 0u, keep_alive);
    memcpy(lead + lp, pfx, plen);
    lp += plen;
    uint8_t close_brace = '}';
    struct iovec iov[3];
    iov[0].iov_base = lead;
    iov[0].iov_len = lp;
    iov[1].iov_base = (void *)result_obj;
    iov[1].iov_len = obj_len;
    iov[2].iov_base = &close_brace;
    iov[2].iov_len = 1u;
    int rc = write_all_iov(fd, iov, 3);
#ifdef TCP_QUICKACK
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
#endif
    return (rc == 0) ? 0 : -1;
}

// Extract the balanced `{...}` JSON value of `"result":` from a mcp.Session reply.
uint64_t bd_api_http_extract_result_obj(
    const uint8_t *resp,
    size_t resp_len,
    uint8_t *out_buf,
    size_t out_cap
) {
    if (!resp || resp_len == 0u || !out_buf || out_cap == 0u) return 0u;
    const uint8_t *r = (const uint8_t *)memmem(resp, resp_len, "\"result\":", 9u);
    if (!r) return 0u;
    size_t p = (size_t)(r - resp) + 9u;
    while (p < resp_len && (resp[p] == ' ' || resp[p] == '\t' || resp[p] == '\r' || resp[p] == '\n')) p++;
    if (p >= resp_len || resp[p] != '{') return 0u;
    size_t start = p;
    int depth = 0, in_str = 0;
    while (p < resp_len) {
        uint8_t c = resp[p++];
        if (in_str) {
            if (c == '\\' && p < resp_len) p++;
            else if (c == '"') in_str = 0;
        } else {
            if (c == '"') in_str = 1;
            else if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) {
                    size_t n = p - start;
                    if (n > out_cap) return 0u;
                    memcpy(out_buf, resp + start, n);
                    return (uint64_t)n;
                }
            }
        }
    }
    return 0u;
}
